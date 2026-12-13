import { context } from "./chain.js";
import { options } from "./signed.js";
import { NodeRejection } from "./output.js";
import { record, verifyRequestChain } from "../state/config.js";
import { encode, fields, requireWire, token, uint, type WalletScope } from "../protocol/wire.js";
import { freshReplay, query, signedBody, type Client } from "../walletd/query.js";
import { agentPost } from "../walletd/agent-challenge.js";

export const abortDomain = "agent-wallet/evm-transaction-abort/v1";

export async function readTransaction(c: Client, job: string) {
  const result = await query(c, "transaction.read", "/v1/transactions/" + job, job);
  requireWire(record(result) && result.wallet_id === c.scope.wallet && record(result.transaction));
  const view = result.transaction;
  requireWire(view.request_id === job && typeof view.plan_hash === "string" && /^0x[0-9a-f]{64}$/.test(view.plan_hash));
  verifyRequestChain(c.config.chain.chainId, view.chain_id);
  return view;
}

export function abortBody(scope: WalletScope, job: string, view: Record<string, unknown>) {
  requireWire(typeof view.plan_hash === "string" && /^0x[0-9a-f]{64}$/.test(view.plan_hash));
  return encode(fields(abortDomain, scope.environment, scope.instance, scope.wallet, job,
    Buffer.from(view.plan_hash.slice(2), "hex"), uint(view.nonce_generation), uint(view.version, 2n), "CANCEL"));
}

export async function abort(args: string[]) {
  const job = token(args[0]);
  const c = await context(options(args.slice(1), [], ["--wallet", "--chain"]));
  let view = await readTransaction(c, job);
  const stopped = () => view.state === "CANCELLED" || view.state === "ABORTED";
  if (!stopped()) {
    const body = abortBody(c.scope, job, view);
    const proof = signedBody(c, "transaction.cancel", abortDomain, body, freshReplay());
    let rejection;
    try {
      await agentPost(c.config.socket, "/v1/transactions/" + job + ":cancel",
        { body: body.toString("base64"), proof: proof.toString("base64") });
    } catch (error) {
      if (!(error instanceof NodeRejection)) throw error;
      error.requestId = job;
      rejection = error;
    }
    // Confirmation may have won, or another caller may have already stopped the job.
    view = await readTransaction(c, job);
    if (!stopped() && rejection) throw rejection;
    requireWire(stopped());
  }
  return { request_id: job, state: view.state, transaction: view };
}
