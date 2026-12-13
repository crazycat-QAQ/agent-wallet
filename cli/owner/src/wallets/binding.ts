import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { token, readNode, type Registration } from "../nodes/registry.js";
import { acknowledge, releaseExpired } from "../nodes/sequence.js";
import { lookup, deliver, type Receipt, type Delivery } from "../nodes/binding-delivery.js";
import { fields, encode, hash, zero } from "../protocol/wire.js";
import { inspect, checkProof, map, binary, type Binding } from "../protocol/binding.js";
import type { Vault } from "../state/vault.js";
const management = "agent-wallet/local-management-body/v1";
const peer = "agent-wallet/peer-control/v1";
type Attempt = { proof: string; hash: string; body: string; intent: string; receipt?: Receipt };

// A read can be the first evidence that a lost write committed. Save the same
// receipt as deliver() and advance only the original command's sequence slot.
async function installationResult(v: Vault, b: Binding, n: Registration, id: string, pending: Attempt) {
  const out = await lookup(v, n, pending, b.installOperation ?? b.operation);
  if (out.phase === "COMMITTED" && !pending.receipt) {
    const receipt = b.policy ? JSON.parse(binary(out.result, 1024 * 1024).toString()) : out;
    if (b.policy) {
      if (n.pin.role === "policy") {
        const digest = hash("agent-wallet/policy-manifest/v1", binary(b.manifest, 256 * 1024));
        if (receipt.state !== "POLICY_INSTALLED" || receipt.hash !== "0x" + digest.toString("hex"))
          throw Error("INSTALLATION_RESULT_MISMATCH");
      } else {
        if (receipt.state !== "RESERVED") throw Error("INSTALLATION_RESULT_MISMATCH");
        binary(receipt.receipt, 8192);
      }
    }
    const scope = n.pin.environment + "/" + n.pin.instance_id;
    acknowledge(v, scope, pending, () => v.set(id, { ...pending, receipt }));
  }
  return out;
}

export async function reconcileRenewal(v: Vault, application: string, manifest: string, authority: string) {
  const b = v.get<Binding>("binding/" + application);
  if (!b || b.manifest !== manifest || (b.policy ?? b.local) !== authority) return;
  const n = readNode(v, authority);
  const id = ["binding-command", n.pin.environment, n.pin.instance_id, b.installOperation ?? b.operation].join("/");
  const pending = v.get<Attempt>(id);
  if (pending && !pending.receipt && (await installationResult(v, b, n, id, pending)).phase !== "COMMITTED")
    throw Error("POLICY_HEAD_UNCONFIRMED");
}

async function retryProof(v: Vault, b: Binding) {
  if (!b.proof) return { application_id: b.application, state: "AWAITING_PROOF" };
  const old = b.installOperation ?? b.operation;
  const packet = (n: Registration) =>
    "binding-command/" + n.pin.environment + "/" + n.pin.instance_id + "/" + old;
  const a = readNode(v, b.local);
  const policy = b.policy ? readNode(v, b.policy) : undefined;
  const attempts = policy ? [policy, a] : [a];
  let reservation: Buffer | undefined;
  for (const n of attempts) {
    const id = packet(n),
      pending = v.get<Attempt>(id);
    if (!pending) continue;
    const scope = n.pin.environment + "/" + n.pin.instance_id,
      r = await installationResult(v, b, n, id, pending);
    if (r.phase === "COMMITTED") {
      if (n !== a || !policy) return { ...r, state: "ALREADY_INSTALLED" };
      const hold = JSON.parse(binary(r.result, 65536).toString());
      reservation = binary(hold.receipt, 8192);
    } else {
      if (r.original_expired !== true) throw Error("INSTALLATION_STILL_PENDING");
      releaseExpired(v, scope, pending.hash, r.head_sequence, r.head_hash, () => {
        v.set(id + "/expired/" + pending.hash, pending);
        v.set(id, null);
      });
    }
  }
  if (Date.now() < Number(map(binary(b.proof, 8192)).get(1).get(3).get(5)))
    throw Error("AGENT_PROOF_STILL_VALID");
  if (reservation && policy && b.policy) {
    const version = map(binary(b.manifest, 256 * 1024)).get(7);
    const cancel = async (
      alias: string,
      n: Registration,
      action: string,
      suffix: string,
      payload: Buffer,
    ) => {
      const op = old + suffix;
      const raw = encode(
        fields(
          peer,
          1,
          action,
          n.pin.environment,
          n.pin.instance_id,
          b.pair,
          op,
          b.wallet,
          version,
          "",
          payload,
          Buffer.alloc(0),
        ),
      );
      return deliver(v, {
        node: alias,
        operation: op,
        type: action + ".v1",
        body: raw,
        digest: hash(peer + "\0", raw),
        path: "/v1/admin/peer-control",
      });
    };
    const fence = await cancel(b.policy, policy, "policy.install.abort", "-abort", reservation);
    if (fence.state !== "ABORTED") throw Error("INSTALLATION_RESULT_MISMATCH");
    const release = await cancel(
      b.local,
      a,
      "policy.reserve.release",
      "-release",
      binary(fence.receipt, 8192),
    );
    if (release.state !== "RELEASED") throw Error("INSTALLATION_RESULT_MISMATCH");
  }
  v.transaction(() => {
    v.set("binding-history/" + b.application + "/" + old, b);
    v.set("binding/" + b.application, { ...b, proof: undefined, installOperation: randomUUID() });
  });
  return { application_id: b.application, state: "AWAITING_PROOF" };
}

export async function bindingCommand(
  v: Vault,
  action: string,
  application: string,
  opts: Record<string, string>,
  suppliedManifest?:string,
  recovery?:Binding["recovery"],
) {
  token(application);
  const slot = "binding/" + application;
  let b = v.get<Binding>(slot);
  const starting = action === "draft" || action === "apply";
  if (starting && !b) {
    const raw = suppliedManifest ?? readFileSync(opts.manifest, "utf8").trim(),
      local = token(opts.local),
      wallet = token(opts.wallet);
    const operation = randomUUID(),
      draft: Binding = { application, manifest: raw, local, wallet, operation, recovery, expires: 0 };
    const node = readNode(v, local);
    if (opts.policy) {
      draft.policy = token(opts.policy);
      const p = readNode(v, draft.policy).pin;
      if (p.role !== "policy" || p.environment !== node.pin.environment)
        throw Error("BINDING_SCOPE_MISMATCH");
      const scope = [p.environment, node.pin.instance_id, p.instance_id].join("/");
      const pair = v.get<{ id: string }>("pair/" + scope);
      if (opts.pair && pair && opts.pair !== pair.id) throw Error("BINDING_SCOPE_MISMATCH");
      draft.pair = opts.pair ?? pair?.id;
      if (!draft.pair || !/^[a-f0-9]{64}$/.test(draft.pair)) throw Error("PAIR_ID_REQUIRED");
    } else if (opts.pair) {
      throw Error("BINDING_SCOPE_MISMATCH");
    }
    if (action === "apply") draft.ownerOnly = true;
    const { manifest } = inspect(v, draft, node);
    if (draft.ownerOnly && BigInt(manifest.get(7)) === 1n) throw Error("AGENT_PROOF_REQUIRED");
    draft.expires = Math.min(Date.now() + 900000, Number(manifest.get(14)));
    b = v.transaction(() => {
      const existing = v.get<Binding>(slot);
      if (existing) throw Error("BINDING_COMMAND_CONFLICT");
      v.set(slot, draft);
      return draft;
    });
  }
  if (!b) throw Error("BINDING_APPLICATION_UNKNOWN");
  if (
    starting &&
    ((action === "apply") !== !!b.ownerOnly || JSON.stringify(recovery)!==JSON.stringify(b.recovery) ||
      (opts.wallet && opts.wallet !== b.wallet) ||
      (opts.local && opts.local !== b.local) ||
      (opts.policy && opts.policy !== b.policy) ||
      (opts.pair && opts.pair !== b.pair) ||
      (suppliedManifest!==undefined && suppliedManifest!==b.manifest) || (opts.manifest && readFileSync(opts.manifest, "utf8").trim() !== b.manifest))
  )
    throw Error("BINDING_COMMAND_CONFLICT");
  if (action === "status") {
    const aliases = b.policy ? [b.policy, b.local] : [b.local];
    for (const alias of aliases) {
      const node = readNode(v, alias),
        key =
          "binding-command/" +
          node.pin.environment +
          "/" +
          node.pin.instance_id +
          "/" +
          (b.installOperation ?? b.operation);
      const original = v.get<Attempt>(key);
      if (original)
        return { ...(await installationResult(v, b, node, key, original)), node: alias };
    }
    throw Error("NO_INSTALLATION_ATTEMPT");
  }
  const a = readNode(v, b.local),
    parsed = inspect(v, b, a),
    { manifest, agent, digest } = parsed;
  const env = a.pin.environment,
    instance = a.pin.instance_id,
    wallet = b.wallet;
  const handoff = (type: string, operation: string, content: Buffer) =>
    deliver(v, {
      node: b.local,
      wallet,
      operation,
      type,
      path: "/v1/admin/agent-bindings:" + type.split(".")[2],
      body: content,
      digest: hash(type + "\0", content),
    });
  if (action === "draft") {
    const op = b.operation + "-draft",
      type = "agent.binding.draft.v1";
    await handoff(
      type,
      op,
      encode(
        fields(
          type,
          1,
          env,
          instance,
          wallet,
          op,
          application,
          parsed.raw,
          digest,
          agent.get(2),
          b.expires,
          b.recovery ? fields(b.recovery.id,b.recovery.source,b.recovery.target,b.recovery.keyRef) : new Map(),
        ),
      ),
    );
    return {
      application_id: application,
      wallet_id: wallet,
      manifest_hash: digest.toString("hex"),
      state: "DRAFT",
    };
  }
  if (action === "read") {
    // Persist each poll ID until acknowledged. A completed poll with no proof may be repeated.
    const readKey = slot + "/read",
      op = v.get<string>(readKey) ?? randomUUID();
    v.set(readKey, op);
    const type = "agent.binding.read.v1",
      r = await handoff(type, op, encode(fields(type, 1, env, instance, wallet, op, application)));
    if (r.phase === "COMMITTED") {
      v.set(readKey, null);
      return bindingCommand(v, "read", application, opts);
    }
    if (
      r.application_id !== application ||
      r.manifest_hash !== digest.toString("hex") ||
      r.manifest !== b.manifest
    )
      throw Error("BINDING_SCOPE_MISMATCH");
    v.set(readKey, null);
    if (r.state === "PROVED") {
      checkProof(parsed, binary(r.proof, 8192), Date.now());
      if (b.proof && b.proof !== r.proof) {
        const id = "binding-command/" + env + "/" + instance + "/" + (b.installOperation ?? b.operation);
        if (v.get(id)) throw Error("RECONCILE_INSTALLATION_FIRST");
      }
      b.proof = String(r.proof);
    }
    v.transaction(() => {
      v.set(slot, b);
      v.set(readKey, null);
    });
    return {
      application_id: application,
      wallet_id: wallet,
      state: r.state,
      manifest_hash: r.manifest_hash,
    };
  }
  if (b.recovery) throw Error("RECOVERY_COMPLETION_REQUIRED");
  if (action === "prepare") {
    if (b.policy) throw Error("LOCAL_HD_REQUIRED");
    const op = b.operation + "-prepare",
      domain = management,
      packageHash = opts["package-hash"];
    if (!/^[a-f0-9]{64}$/.test(packageHash) || !/^[1-9][0-9]{0,18}$/.test(opts["wallet-version"]))
      throw Error("INVALID_BINDING_INPUT");
    const body = encode(
      fields(
        domain,
        1,
        "wallet.activate",
        env,
        instance,
        wallet,
        op,
        token(opts.creation),
        "",
        BigInt(opts["wallet-version"]),
        0,
        "",
        Buffer.alloc(33),
        zero,
        digest,
        Buffer.from(packageHash, "hex"),
        token(opts.verification),
      ),
    );
    return deliver(v, {
      node: b.local,
      wallet,
      operation: op,
      type: "wallet.activate.v1",
      body,
      digest: hash(domain + "\0", body),
      path: "/v1/admin/wallets/" + wallet + ":prepare-activation",
    });
  }
  if (action === "retry-proof") return retryProof(v, b);
  if (action !== "install" && action !== "apply") throw Error("USAGE");
  const op = b.installOperation ?? b.operation,
    originalProof = b.proof;
  if (!originalProof && !b.ownerOnly) throw Error("AGENT_PROOF_REQUIRED");
  const proof = originalProof ? binary(originalProof, 8192) : Buffer.alloc(0),
    version = manifest.get(7);
  const proofExpiry = originalProof ? Number(map(proof).get(1).get(3).get(5)) : Number(manifest.get(14));
  const signed = parsed.signManifest();
  if (!b.policy) {
    const initial = BigInt(version) === 1n,
      body = encode(
        fields(
          1,
          env,
          instance,
          wallet,
          manifest.get(6),
          op,
          digest,
          originalProof ? hash("agent-wallet/policy-agent-possession-proof/v1", proof) : zero,
        ),
      );
    return deliver(v, {
      node: b.local,
      wallet,
      operation: op,
      validUntil: proofExpiry,
      type: "policy.write.v1",
      body,
      digest: hash("agent-wallet/policy-activation-body/v1", body),
      path: initial ? "/v1/admin/wallets/" + wallet + ":activate" : "/v1/admin/policies/" + wallet,
      method: initial ? undefined : "PUT",
      policy: { manifest: signed.toString("base64"), possession: originalProof },
    });
  }
  const policyNode = readNode(v, b.policy);
  const peerCommand = (alias: string, target: string, action: string, possession: Buffer): Delivery => {
    const body = encode(
      fields(peer, 1, action, env, target, b.pair, op, wallet, version, "", signed, possession),
    );
    return {
      node: alias,
      operation: op,
      validUntil: proofExpiry,
      type: "instance.peer." + action + ".v1",
      body,
      digest: hash(peer + "\0", body),
      path: "/v1/admin/peer-control",
    };
  };
  const hold = await deliver(v, peerCommand(b.local, instance, "policy.reserve", proof));
  binary(hold.receipt, 8192);
  const bundle = Buffer.from(JSON.stringify({ proof: originalProof, reservation: hold.receipt }));
  const receipt = await deliver(v, peerCommand(b.policy, policyNode.pin.instance_id, "policy.install", bundle));
  if (receipt.state !== "POLICY_INSTALLED" || receipt.hash !== "0x" + digest.toString("hex"))
    throw Error("INSTALLATION_RESULT_MISMATCH");
  return {...receipt, wallet_id:wallet, policy_version:String(version), installed_on:b.policy, sync_unverified_on:b.local};
}
