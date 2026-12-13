import {readQuota} from "./quota.js";
import {original} from "../protocol/replacement.js";
import {checkRpc, rpc} from "../walletd/status.js";
import type {Chain} from "../state/config.js";
import {publicIdentity} from "../identity/envelope.js";
import { options } from "./signed.js";
import { postStage, stageReplay } from "../walletd/retry.js";
import { context } from "./chain.js";
import type { Prepared } from "./confirm.js";
import { query, signedBody, freshReplay, type Client } from "../walletd/query.js";
import { agentPost } from "../walletd/agent-challenge.js";
import { fields, encode, requireWire, token } from "../protocol/wire.js";
import { record, verifyRequestChain } from "../state/config.js";
import { RequestJournal } from "../state/requests.js";

export async function report(
  c: Client,
  p: Prepared,
  obs: { report_id: string; outcome: string; transaction_hash: string; attempt: string },
) {
  if (obs.outcome === "UNKNOWN") return;
  const domain = "agent-wallet/broadcast-report/v1",
    path = "/v1/transactions/" + p.plan.job + ":report-broadcast";
  const body = encode(
    fields(
      domain,
      1,
      c.scope.environment,
      c.scope.instance,
      c.scope.wallet,
      p.plan.job,
      obs.report_id,
      Buffer.from(p.plan.hash, "hex"),
      p.plan.generation,
      obs.attempt,
      obs.outcome,
      Buffer.from(obs.transaction_hash.slice(2), "hex"),
      obs.outcome === "SUBMITTED" ? "NONE" : obs.outcome === "FAILED" ? "DESTINATION_REJECTED" : "UNKNOWN",
    ),
  );
  const db = await RequestJournal.open();
  try {
    const packet = db.stage(p.identity, p.business, p.intent, "report-" + obs.report_id, "start", (r) => ({
      method: "POST",
      path,
      body,
      proof: signedBody(c, "transaction.report-broadcast", domain, body, stageReplay(r)),
    }));
    requireWire(packet.body.equals(body));
    if (!packet.receipt) {
      const out = await postStage(c, packet, "transaction.report-broadcast", domain, (proof) =>
        agentPost(c.config.socket, path, { body: body.toString("base64"), proof: proof.toString("base64") }),
      );
      requireWire(record(out) && out.ReportID === obs.report_id);
      db.acknowledge(packet.request, encode(fields(obs.report_id, p.plan.hash)));
    }
  } finally {
    db.close();
  }
}
type ExpectedTransfer = {contract:string; from:string; to:string; amount:string};
function transferInReceipt(receipt:Record<string,unknown>, expected:ExpectedTransfer) {
  const topic = (addr:string) => "0x"+addr.slice(2).toLowerCase().padStart(64,"0");
  const signature = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";
  return Array.isArray(receipt.logs) && receipt.logs.some(log=> record(log) && log.removed!==true &&
    typeof log.address==="string" && log.address.toLowerCase()===expected.contract &&
    log.transactionHash===receipt.transactionHash && log.blockHash===receipt.blockHash &&
    Array.isArray(log.topics) && log.topics.length===3 && log.topics[0]===signature &&
    String(log.topics[1]).toLowerCase()===topic(expected.from) && String(log.topics[2]).toLowerCase()===topic(expected.to) &&
    typeof log.data==="string" && /^0x[0-9a-f]{64}$/i.test(log.data) && BigInt(log.data)===BigInt(expected.amount));
}

export async function chainEvidence(chain:Chain, hash:string, expected?:ExpectedTransfer) {
  try {
    requireWire(/^0x[0-9a-f]{64}$/.test(hash));
    await checkRpc(chain);
    const receipt=await rpc(chain,"eth_getTransactionReceipt",[hash]);
    if(receipt===null) return {observed_at:new Date().toISOString(),state:"AWAITING_RECEIPT"};
    const quantity = (v:unknown):v is string => typeof v==="string" && /^0x(0|[1-9a-f][0-9a-f]{0,15})$/i.test(v);
    requireWire(record(receipt) && receipt.transactionHash===hash && typeof receipt.blockHash==="string" && /^0x[a-f0-9]{64}$/i.test(receipt.blockHash) &&
      quantity(receipt.blockNumber) && quantity(receipt.transactionIndex) && (receipt.status==="0x0" || receipt.status==="0x1"));
    // A cached receipt can outlive a reorg. Ask for the current block at that
    // height, and match the transaction at the position claimed by the receipt.
    const block=await rpc(chain,"eth_getBlockByNumber",[receipt.blockNumber,false]);
    requireWire(record(block) && block.hash===receipt.blockHash && block.number===receipt.blockNumber &&
      Array.isArray(block.transactions) && block.transactions[Number(BigInt(receipt.transactionIndex))]===hash);
    const heights=await Promise.all(["latest","finalized"].map(async tag=>{
      try { const block=await rpc(chain,"eth_getBlockByNumber",[tag,false]);
        return record(block) && typeof block.number==="string" && /^0x[0-9a-f]+$/i.test(block.number) ? BigInt(block.number).toString():null;
      } catch {return null;}
    }));
    return {observed_at:new Date().toISOString(), state:receipt.status==="0x1"?"EXECUTION_SUCCEEDED":"EXECUTION_FAILED",receipt_block:BigInt(receipt.blockNumber).toString(),
      token_transfer_observed: expected ? receipt.status==="0x1" && transferInReceipt(receipt,expected) : undefined,
      block_hash:receipt.blockHash,latest_block:heights[0],finalized_block:heights[1]};
  } catch { return {state:"UNVERIFIED",observed_at:new Date().toISOString()}; }
}

export async function observe(cmd: string, args: string[]) {
  const evidence = cmd==="status" && args.includes("--chain-evidence");
  if(evidence) args=args.filter(arg=>arg!=="--chain-evidence");
  const single = ["status", "wait", "reconcile"].includes(cmd);
  const byKey=cmd==="status" && args[0]?.startsWith("--");
 let job = single && !byKey ? token(args[0]) : "";
  const opts = options(
    single && !byKey ? args.slice(1) : args,
    [],
    [
      ...(byKey ? ["--business-key"]:[]),
      "--wallet",
      "--chain",
      ...(cmd === "wait"
        ? ["--cursor", "--seconds"]
        : cmd === "events"
          ? ["--cursor", "--limit"]
          : cmd === "list"
            ? ["--after-id", "--limit"]
            : []),
    ],
  );
  const c = await context(opts);
  if(byKey) {
    if(!opts.has("--business-key")) throw Error("USAGE");
    const db=await RequestJournal.open();
    try { const saved=db.payment({...c.scope,keyId:publicIdentity(c.key).key_id},opts.get("--business-key"));
      if(!saved.receipt)throw Error("REQUEST_EVIDENCE_MISSING");
      job=token(saved.receipt.request_id);
    } finally { db.close(); }
  }
  const cursor = BigInt(opts.get("--cursor") ?? "0"),
    limit = cmd === "list" || cmd === "events" ? Number(opts.get("--limit") ?? "50") : 0;
  const timeout = cmd === "wait" ? Number(opts.get("--seconds") ?? "10") : 0;
  requireWire(
    cursor >= 0n &&
      cursor < 1n << 63n &&
      (!["events", "list"].includes(cmd) || (Number.isInteger(limit) && limit >= 1 && limit <= 100)) &&
      (cmd !== "wait" || (Number.isInteger(timeout) && timeout >= 1 && timeout <= 20)),
  );
  const path =
    cmd === "events"
      ? "/v1/events"
      : "/v1/transactions" + (single ? "/" + job : "") + (cmd === "wait" ? "/wait" : "");
  const result = await query(
    c,
    cmd === "events" ? "events.read" : cmd === "wait" ? "transaction.wait" : "transaction.read",
    path,
    job,
    cursor,
    opts.get("--after-id"),
    limit,
    timeout,
  );
  requireWire(record(result) && result.wallet_id === c.scope.wallet);
  if (single) {
    requireWire(record(result.transaction) && result.transaction.request_id === job);
    if (opts.has("--chain") || cmd === "reconcile") verifyRequestChain(c.config.chain.chainId, result.transaction.chain_id);
  }
  if (cmd === "reconcile") {
    const tx = result.transaction;
    requireWire(record(tx) && typeof tx.plan_hash === "string" && /^0x[0-9a-f]{64}$/.test(tx.plan_hash));
    const r = freshReplay(),
      domain = "agent-wallet/reconcile-request-body/v1";
    const body = encode(
      fields(
        domain,
        1,
        c.scope.environment,
        c.scope.instance,
        c.scope.wallet,
        job,
        r.request,
        Buffer.from(tx.plan_hash.slice(2), "hex"),
      ),
    );
    const proof = signedBody(c, "transaction.reconcile", domain, body, r);
    const reconciled = await agentPost(c.config.socket, path + ":reconcile", {
      body: body.toString("base64"),
      proof: proof.toString("base64"),
    }, 65536, 35000);
    requireWire(record(reconciled) && record(reconciled.transaction) && reconciled.transaction.request_id === job);
    return reconciled;
  }
  if (evidence && record(result.transaction) && typeof result.transaction.transaction_hash==="string") {
    verifyRequestChain(c.config.chain.chainId,result.transaction.chain_id);
    let expected:ExpectedTransfer|undefined;
    const db=await RequestJournal.open();
    try {
      const {plan,from}=original(db,{...c.scope,keyId:publicIdentity(c.key).key_id},job,c.wallet.mode);
      requireWire(result.transaction.plan_hash==="0x"+plan.hash);
      if(plan.intent.token) expected={contract:plan.intent.token,from,to:plan.intent.recipient,amount:plan.intent.amount_base_units};
    } catch(err) {
      if(!(err instanceof Error && err.message==="REQUEST_EVIDENCE_MISSING"))throw err;
    } finally { db.close(); }
    result.agent_rpc_observation = await chainEvidence(c.config.chain,result.transaction.transaction_hash,expected);
  }
  const tx = result.transaction;
  const observed = result.agent_rpc_observation;
  if (cmd === "status" && record(tx) && (tx.receipt_block !== undefined || tx.finalized === true ||
      (record(observed) && observed.receipt_block !== undefined))) {
    // The ledger can be unavailable while the RPC receipt is already known.
    result.quota_observation = {state:"UNVERIFIED"};
    if (c.wallet.actions.includes("transaction.quota")) {
      try {
        const quota = await readQuota(c);
        const chain = quota.chains.find(row => record(row) && row.chain_id === tx.chain_id);
        if (record(chain)) result.quota_observation = {
          state:"VERIFIED", chain_id:chain.chain_id, as_of:quota.as_of, ledger_version:quota.ledger_version,
          outstanding_slots_remaining:chain.outstanding_slots_remaining, outstanding_slots_limit:chain.outstanding_slots_limit,
        };
      } catch { /* Preserve the independently verified payment status. */ }
    }
  }
  return result;
}
