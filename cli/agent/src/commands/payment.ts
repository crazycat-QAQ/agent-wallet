import { unpackPrepare, replacementTarget, original, replacementDomain, verifyReplacement } from "../protocol/replacement.js";
import { PrepareUnavailable } from "./output.js";
import { context } from "./chain.js";
import { options } from "./signed.js";
import { confirm } from "./confirm.js";
import { postStage, stageReplay } from "../walletd/retry.js";
import { broadcast, transactionView } from "./broadcast.js";
import { report } from "./observation.js";
import { terms, paymentOptions } from "./terms.js";
import { intentDomain, type Kind } from "./intent.js";
import { RequestJournal } from "../state/requests.js";
import { record, verifyRequestChain } from "../state/config.js";
import { publicIdentity } from "../identity/envelope.js";
import { bytes, encode, fields, requireWire } from "../protocol/wire.js";
import { checkRpc, rpc } from "../walletd/status.js";
import { numberWord, verifyPlan } from "../protocol/plan.js";
import { signedBody, type Client } from "../walletd/query.js";
import { agentPost } from "../walletd/agent-challenge.js";

export async function prepare(c: Client, business: string, body: Buffer, from: string, autoConfirm: boolean) {
  const { variant, chain } = unpackPrepare(body);
  verifyRequestChain(c.config.chain.chainId, chain);
  const db = await RequestJournal.open();
  const intent = encode(fields(body, from, c.wallet.mode, autoConfirm));
  const identity = { ...c.scope, keyId: publicIdentity(c.key).key_id };
  try {
    const target = variant && replacementTarget(variant);
    const action = target?.action ?? "transaction.prepare";
    const domain = target ? replacementDomain : intentDomain;
    const path = target ? "/v1/transactions/" + target.source + ":" + target.suffix : "/v1/transactions:prepare";
    const packet = db.stage(identity, business, intent, "prepare", "start", (r) => ({
      method: "POST",
      path,
      body,
      proof: signedBody(c, action, domain, body, stageReplay(r)),
    }));
    requireWire(packet.body.equals(body));
    // Store only the fields that authorize confirmation. Node state can advance between retries.
    let reply;
    if (packet.receipt) reply = JSON.parse(packet.receipt.toString());
    else {
      reply = await postStage(c, packet, action, domain, (proof) =>
        agentPost(
          c.config.socket,
          packet.path,
          { body: body.toString("base64"), proof: proof.toString("base64") },
          512 * 1024, 30_000,
        ),
      ).catch(e => {
        if (e instanceof Error && e.message === "NODE_UNAVAILABLE") throw new PrepareUnavailable(business);
        throw e;
      });
    }
    requireWire(record(reply));
    const plan = variant && target
      ? verifyReplacement(reply, variant, original(db, identity, target.source, c.wallet.mode), c.wallet.mode, c.scope)
      : verifyPlan(reply, body, from, c.wallet.mode, c.scope.environment);
    db.acknowledge(
      packet.request,
      Buffer.from(
        JSON.stringify({
          request_id: plan.job,
          plan: reply.plan,
          confirmation_body: reply.confirmation_body,
          plan_hash: plan.hash,
        }),
      ),
    );
    return { plan, intent, identity, business, replacement: target, freshlyPrepared: !packet.receipt && reply.state === "PREPARED" };
  } finally {
    db.close();
  }
}
export async function payment(kind: Kind, args: string[]) {
  const switches = ["--auto-confirm", "--prepare-only", "--dry-run"];
  const modes = args.filter((arg) => switches.includes(arg));
  if (modes.length > 1 || (modes.length === 1 && args.indexOf(modes[0]) % 2 !== 0)) throw Error("USAGE");
  const dryRun = modes[0] === "--dry-run";
  const autoConfirm = modes[0] === "--auto-confirm";
  const opts = paymentOptions(kind, args.filter(arg => !switches.includes(arg)), dryRun ? "dry-run" : "payment");
  const c = await context(opts,"source"),
    input = await terms(c, kind, opts);
  if (dryRun) {
    await checkRpc(c.config.chain);
    const block = await rpc(c.config.chain, "eth_getBlockByNumber", ["latest", false]);
    requireWire(record(block) && typeof block.hash === "string" && /^0x[0-9a-f]{64}$/i.test(block.hash));
    const fees = input.fees;
    const gasFields = fees && {
      gas: "0x" + fees.gas.toString(16),
      maxFeePerGas: "0x" + fees.cap.toString(16),
      maxPriorityFeePerGas: "0x" + fees.tip.toString(16),
    };
    const result = await rpc(c.config.chain, "eth_call", [
      { ...input.tx, ...gasFields },
      { blockHash: block.hash, requireCanonical: true },
    ]);
    requireWire(typeof result === "string" && /^0x(?:[0-9a-f]{2})*$/i.test(result));
    return { state: "SIMULATED", block_hash: block.hash, chain_id: c.config.chain.chainId, result };
  }
  const prepared = await prepare(c, opts.get("--business-key")!, input.body, input.from, autoConfirm);
  return autoConfirm ? confirmAndBroadcast(c, prepared) : preview(c, prepared);
}

type PreparedPayment = Awaited<ReturnType<typeof prepare>>;

export async function preview(c: Client, prepared: PreparedPayment) {
  const { plan, replacement } = prepared;
  // The durable receipt proves the plan contents. Only A knows its current state.
  const view = prepared.freshlyPrepared ? undefined : await transactionView(c, prepared);
  let state: unknown = "PREPARED";
  if (view) state = view.nonce_finalized === true ? view.execution_status : view.state;
  requireWire(typeof state === "string");
  if (state === "PREPARED" && plan.deadline !== null && Date.parse(plan.deadline) <= Date.now()) throw Error("PLAN_EXPIRED");
  const calldata = plan.tx.get(6);
  requireWire(Buffer.isBuffer(calldata));
  return {
    request_id: plan.job,
    state,
    view: state === "PREPARED" ? undefined : view,
    source_request_id: replacement?.source,
    replacement: replacement?.suffix,
    plan_hash: plan.hash,
    deadline: plan.deadline,
    nonce: plan.nonce,
    fee_quote: plan.quote,
    intent: plan.intent,
    transaction: {
      chain_id: plan.chain,
      from: "0x" + bytes(plan.tx.get(2), 20).toString("hex"),
      to: "0x" + bytes(plan.tx.get(3), 20).toString("hex"),
      value_wei: numberWord(plan.tx.get(5)),
      calldata: "0x" + calldata.toString("hex"),
      gas_limit: plan.tx.get(7),
      max_fee_per_gas_wei: numberWord(plan.tx.get(8)),
      max_priority_fee_per_gas_wei: numberWord(plan.tx.get(9)),
    },
  };
}

async function confirmAndBroadcast(c: Client, prepared: PreparedPayment) {
  const { plan } = prepared;
  const {view, ...result} = await confirm(c, prepared);
  const chain = await broadcast(c, prepared, "initial",view);
  if (chain.observation) await report(c, prepared, chain.observation);
  return {
    ...result,
    ...chain,
    state: chain.view.state,
    plan_hash: plan.hash,
    nonce: plan.nonce,
    fee_quote: plan.quote,
  };
}

export async function continuePayment(action: "confirm" | "resume" | "rebroadcast", args: string[]) {
  const job = args[0] && !args[0].startsWith("--") ? args[0] : undefined;
  const required = action === "confirm" ? ["--plan-hash"] : action === "rebroadcast" ? ["--observation"] : [];
  const opts = options(job ? args.slice(1) : args, required, ["--business-key", "--wallet", "--chain"]);
  if (Boolean(job) === opts.has("--business-key")) throw Error("USAGE");
  const expectedHash = opts.get("--plan-hash")?.replace(/^0x/, "");
  if (action === "confirm" && (!job || !expectedHash || !/^[0-9a-f]{64}$/.test(expectedHash))) throw Error("USAGE");
  const c = await context(opts);
  const db = await RequestJournal.open();
  let stored;
  try {
    stored = db.payment({ ...c.scope, keyId: publicIdentity(c.key).key_id }, opts.get("--business-key"), job);
  } finally {
    db.close();
  }
  const body = stored.intent.get(1),
    from = stored.intent.get(2),
    autoConfirm = stored.intent.get(4);
  requireWire(
    Buffer.isBuffer(body) &&
      typeof from === "string" &&
      stored.intent.get(3) === c.wallet.mode &&
      typeof autoConfirm === "boolean",
  );
  const prepared = await prepare(c, stored.business, body, from, autoConfirm);
  requireWire(prepared.plan.chain === c.config.chain.chainId && (!job || prepared.plan.job === job));
  if (action === "confirm") {
    if (expectedHash !== prepared.plan.hash) throw Error("PLAN_HASH_MISMATCH");
    return confirmAndBroadcast(c, prepared);
  }
  if (action === "rebroadcast") {
    if (!stored.confirmStarted) throw Error("CONFIRMATION_REQUIRED");
    const result = await broadcast(c, prepared, "retry-" + opts.get("--observation"));
    if (result.observation) await report(c, prepared, result.observation);
    return { request_id: prepared.plan.job, ...result };
  }
  return autoConfirm || stored.confirmStarted ? confirmAndBroadcast(c, prepared) : preview(c, prepared);
}
