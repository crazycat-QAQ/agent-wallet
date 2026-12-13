import { randomUUID } from "node:crypto";
import { readNode, token, type Registration } from "../nodes/registry.js";
import { acknowledge, releaseExpired, reserve } from "../nodes/sequence.js";
import { lookup } from "../nodes/binding-delivery.js";
import { post } from "../nodes/transport.js";
import { type Binding } from "../protocol/binding.js";
import {
  limits,
  grantBody,
  reviewPlan,
  grantDomain,
  queryDomain,
  type Reviewed,
} from "../protocol/cancel-grant.js";
import { fields, encode, hash, signCommand, zero } from "../protocol/wire.js";
import { type Vault } from "../state/vault.js";

type Pending = ReturnType<typeof reserve>;
type Issued = {
  caps: ReturnType<typeof limits>;
  expires: number;
  digest: string;
  pending: Pending;
  proofExpires: number;
};
type Draft = {
  local: string;
  wallet: string;
  request: string;
  binding: string;
  readID: string;
  reviewedID?: string;
  plan?: Reviewed;
  issued?: Issued;
  receipt?: Record<string, unknown>;
  absent?: boolean;
};

function query(node: Registration, d: Draft, op: string, grant?: { id: string; digest: string }) {
  const m = fields(
    queryDomain,
    1,
    "transaction.owner.read",
    node.pin.environment,
    node.pin.instance_id,
    d.wallet,
    d.request,
    op,
    0,
    "",
    0,
    0,
  );
  if (grant) {
    m.set(13, grant.id);
    m.set(14, Buffer.from(grant.digest, "hex"));
  }
  return encode(m);
}
function packet(
  v: Vault,
  node: Registration,
  wallet: string,
  op: string,
  domain: string,
  type: string,
  raw: Buffer,
  sequence: number,
  previous: string,
  expires: number,
) {
  return {
    body: raw.toString("base64"),
    ...signCommand(v.identity, {
      env: node.pin.environment,
      instance: node.pin.instance_id,
      wallet,
      operation: op,
      type,
      digest: hash(domain + "\0", raw),
      issued: Date.now(),
      expires,
      sequence,
      previous: Buffer.from(previous, "hex"),
    }),
  };
}
function matches(ref: Record<string, unknown>, id: string, digest: string) {
  const h = ref.grant_hash;
  if (
    ref.grant_id !== id ||
    !Array.isArray(h) ||
    h.length !== 32 ||
    !h.every((n) => Number.isInteger(n) && n >= 0 && n <= 255) ||
    Buffer.from(h).toString("hex") !== digest
  )
    throw Error("GRANT_RECEIPT_MISMATCH");
}
function wire(p: Pending) {
  return { body: p.body, proof: p.proof };
}

export async function cancelGrant(v: Vault, action: string, id: string, opts: Record<string, string>) {
  const allowed: Record<string, string[]> = {
    inspect: ["local", "wallet", "request", "binding"],
    cancel: [
      "plan-hash",
      "max-fee-per-gas-wei",
      "max-priority-fee-per-gas-wei",
      "gas-budget-wei",
      "max-variants",
      "seconds",
    ],
    status: [],
  };
  if (
    !Object.hasOwn(allowed, action) ||
    Object.keys(opts).some((k) => k !== "passphrase-fd" && k !== "json" && !allowed[action].includes(k))
  )
    throw Error("USAGE");
  const slot = "cancel-grant/" + token(id);
  const load = () => v.get<Draft>(slot)!;
  const d = v.transaction(() => {
    let row = load();
    if (action === "inspect") {
      const target = {
        local: token(opts.local),
        wallet: token(opts.wallet),
        request: token(opts.request),
        binding: token(opts.binding),
      };
      if (row && (Object.keys(target) as (keyof typeof target)[]).some((k) => row[k] !== target[k]))
        throw Error("GRANT_ID_CONFLICT");
      if (!row) {
        row = { ...target, readID: randomUUID() };
        v.set(slot, row);
      }
    }
    if (!row) throw Error("GRANT_INSPECT_REQUIRED");
    // Older reviewed drafts kept the ID of the completed read in readID.
    if (row.plan && !row.issued && !row.reviewedID && action !== "status") {
      row = { ...row, reviewedID: row.readID, readID: randomUUID() };
      v.set(slot, row);
    }
    return row;
  });
  const node = readNode(v, d.local),
    scope = node.pin.environment + "/" + node.pin.instance_id;
  if (node.pin.role !== "local") throw Error("GRANT_LOCAL_NODE_REQUIRED");
  const path = "/v1/admin/transactions/" + encodeURIComponent(d.request);

  const context = { v, node, d, scope, slot, path, load };
  if (action === "inspect") return inspectOriginal(context);
  if (!d.plan) throw Error("GRANT_INSPECT_REQUIRED");
  let issued = d.issued;
  if (action === "cancel") {
    if (opts["plan-hash"]?.replace(/^0x/, "") !== d.plan.plan_hash.slice(2)) throw Error("GRANT_PLAN_MISMATCH");
    const caps = limits(opts);
    const plan = issued ? d.plan : await inspectOriginal(context);
    issued = signGrant(context, id, plan, caps);
  }
  if (!issued) throw Error("GRANT_NOT_SIGNED");
  return registration(context, id, issued, action === "cancel");
}

type GrantContext = {
  v: Vault;
  node: Registration;
  d: Draft;
  scope: string;
  slot: string;
  path: string;
  load: () => Draft;
};

async function inspectOriginal({ v, node, d, scope, slot, path, load }: GrantContext) {
  if (d.issued && d.plan) return d.plan;
  const b = v.get<Binding>("binding/" + d.binding);
  if (!b || b.local !== d.local || b.wallet !== d.wallet) throw Error("GRANT_BINDING_MISMATCH");
  if (b.recovery) {
    // Replacement enrollment commits through B and the new A, outside policy.install.
    const base = "recovery-enrollment/" + b.recovery.id;
    const accepted = v.get<{application:string;manifest:string}>(base+"/candidate");
    if (accepted?.application !== d.binding || accepted.manifest !== b.manifest ||
        !v.get(base+"/authority") || !v.get(base+"/local"))
      throw Error("BINDING_INSTALLATION_REQUIRED");
  } else {
    const installNode = b.policy ? readNode(v, b.policy) : node;
    const installed = v.get<{ receipt?: unknown }>(["binding-command",installNode.pin.environment,
      installNode.pin.instance_id,b.installOperation ?? b.operation].join("/"));
    if (!installed?.receipt) throw Error("BINDING_INSTALLATION_REQUIRED");
  }
  const readKey = slot + "/read/" + d.readID,
    raw = query(node, d, d.readID);
  let pending: Pending | undefined;
  let reply: Record<string, unknown>;
  try {
    reply = await post(
      node,
      path,
      () => {
        pending = reserve(v, scope, readKey, (seq, prev) => {
          const current = load();
          if (current.issued || current.readID !== d.readID) throw Error("GRANT_READ_ALREADY_RESOLVED");
          return packet(
            v,
            node,
            d.wallet,
            d.readID,
            queryDomain,
            "transaction.owner.read.v1",
            raw,
            seq,
            prev,
            Date.now() + 60000,
          );
        });
        return wire(pending);
      },
      "GET",
    );
  } catch (error) {
    if (error instanceof Error && error.message === "GRANT_READ_ALREADY_RESOLVED") {
      const latest = load();
      if (latest.plan && (latest.issued || latest.reviewedID === d.readID)) return latest.plan;
    }
    if (
      !pending ||
      !(error instanceof Error) ||
      !["NODE_REJECTED_NOT_FOUND", "NODE_REJECTED_AUTHENTICATION_EXPIRED"].includes(error.message)
    )
      throw error;
    const result = await lookup(v, node, pending, d.readID);
    const reset = () => {
      if (load().readID === d.readID) v.set(slot, { ...load(), readID: randomUUID() });
    };
    if (result.phase === "COMMITTED") acknowledge(v, scope, pending, reset);
    else if (result.original_expired === true)
      releaseExpired(v, scope, pending.hash, result.head_sequence, result.head_hash, reset);
    throw error;
  }
  // A has consumed this read even if the returned plan is ineligible for a Grant.
  if (reply.wallet_id !== d.wallet || !pending) throw Error("GRANT_PLAN_MISMATCH");
  let plan: Reviewed;
  try {
    plan = reviewPlan(v, node, b, d.request, reply);
    if (d.plan && (plan.plan_hash !== d.plan.plan_hash || plan.nonce_generation !== d.plan.nonce_generation))
      throw Error("GRANT_PLAN_MISMATCH");
  } catch (error) {
    acknowledge(v, scope, pending, () => v.set(slot, { ...load(), readID: randomUUID() }));
    throw error;
  }
  acknowledge(v, scope, pending, () => v.set(slot, { ...load(), plan, reviewedID: d.readID, readID: randomUUID() }));
  return plan;
}

function signGrant(
  { v, node, d, scope, slot, load }: GrantContext,
  id: string,
  plan: Reviewed,
  caps: ReturnType<typeof limits>,
) {
  let issued = d.issued;

  if (!issued) {
    try {
      reserve(v, scope, slot, (seq, prev) => {
        if (load().issued) throw Error("GRANT_ALREADY_SIGNED");
        const now = Date.now(),
          expires = now + caps.seconds * 1000;
        if (expires > plan.binding_expires_at_ms) throw Error("GRANT_EXCEEDS_BINDING_EXPIRY");
        const raw = grantBody(node, id, plan, caps, expires),
          proofExpires = Math.min(expires, now + 60000);
        const signed = packet(
          v,
          node,
          d.wallet,
          id,
          grantDomain,
          "transaction.nonce-repair.grant.v1",
          raw,
          seq,
          prev,
          proofExpires,
        );
        v.set(slot, {
          ...load(),
          issued: {
            caps,
            expires,
            proofExpires,
            digest: hash(grantDomain + "\0", raw).toString("hex"),
            pending: { ...signed, intent: slot },
          },
        });
        return signed;
      });
    } catch (error) {
      if (!(error instanceof Error) || error.message !== "GRANT_ALREADY_SIGNED") throw error;
    }
    issued = load().issued!;
  }
  if (JSON.stringify(caps) !== JSON.stringify(issued.caps)) throw Error("GRANT_ID_CONFLICT");

  return issued;
}

async function registration(
  { v, node, d, scope, slot, path, load }: GrantContext,
  id: string,
  issued: Issued,
  submit: boolean,
) {
  const { pending, digest, expires, proofExpires, caps } = issued;
  const ref = { grant_id: id, grant_hash: digest };
  if (load().absent) throw Error("GRANT_NOT_REGISTERED");
  if (submit && !load().receipt && Date.now() < proofExpires) {
    try {
      const receipt = await post(node, path + ":repair-grant", wire(pending));
      matches(receipt, id, digest);
      acknowledge(v, scope, pending, () => v.set(slot, { ...load(), receipt }));
    } catch (error) {
      if (!(error instanceof Error) || error.message !== "NODE_REJECTED_AUTHENTICATION_EXPIRED") throw error;
    }
  }
  const op = randomUUID(),
    raw = query(node, d, op, { id, digest });
  const read = packet(
    v,
    node,
    d.wallet,
    op,
    queryDomain,
    "transaction.owner.read.v1",
    raw,
    1,
    zero.toString("hex"),
    Date.now() + 60000,
  );
  let state: Record<string, unknown>;
  try {
    const reply = await post(node, path, { body: read.body, proof: read.proof }, "GET");
    if (reply.wallet_id !== d.wallet || !reply.grant || typeof reply.grant !== "object")
      throw Error("GRANT_RECEIPT_MISMATCH");
    state = reply.grant as Record<string, unknown>;
    matches(state, id, digest);
    if (
      !["REGISTERED", "EXPIRED", "EXHAUSTED", "SLOT_CLOSED", "INACTIVE"].includes(String(state.state)) ||
      state.expires_at_ms !== expires ||
      state.max_variants !== caps.max_variants ||
      !Number.isSafeInteger(state.used_variants) ||
      Number(state.used_variants) < 0 ||
      Number(state.used_variants) > caps.max_variants
    )
      throw Error("GRANT_RECEIPT_MISMATCH");
  } catch (error) {
    if (
      !(error instanceof Error) ||
      error.message !== "NODE_REJECTED_NOT_FOUND" ||
      load().receipt ||
      Date.now() < proofExpires
    )
      throw error;
    const r = await lookup(v, node, pending, id);
    if (r.phase !== "UNOBSERVED" || r.original_expired !== true) throw Error("NODE_PROGRESS_CONFLICT");
    releaseExpired(v, scope, pending.hash, r.head_sequence, r.head_hash, () =>
      v.set(slot, { ...load(), absent: true }),
    );
    throw Error("GRANT_NOT_REGISTERED");
  }
  if (!load().receipt) acknowledge(v, scope, pending, () => v.set(slot, { ...load(), receipt: state }));
  if (submit && state.state !== "REGISTERED") throw Error("GRANT_" + state.state);
  return {
    ...ref,
    wallet_id: d.wallet,
    request_id: d.request,
    state: state.state,
    used_variants: state.used_variants,
    max_variants: caps.max_variants,
    expires_at_ms: expires,
  };
}
