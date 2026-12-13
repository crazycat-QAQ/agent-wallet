import { connection } from "../state/config.js";
import type { prepare } from "./payment.js";
import { transactionView } from "./broadcast.js";
import { type Client, signedBody, freshReplay } from "../walletd/query.js";
import { record } from "../state/config.js";
import { RequestJournal } from "../state/requests.js";
import { requireWire } from "../protocol/wire.js";
import { confirmDomain } from "../protocol/plan.js";
import { requestJson } from "../walletd/status.js";
import { NodeRejection, nodeRejection } from "./output.js";
import { postStage, stageReplay } from "../walletd/retry.js";

export type Prepared = Awaited<ReturnType<typeof prepare>>;
type Confirmation = {request_id:string,state:string,authorization_status?:unknown,view?:Awaited<ReturnType<typeof transactionView>>};
export async function confirm(c: Client, p: Prepared):Promise<Confirmation> {
  const asyncMode = c.wallet.mode === "mpc_2of2" && !p.replacement;
  const path = "/v1/transactions/" + p.plan.job + (asyncMode ? ":confirm-async" : ":confirm");
  const db = await RequestJournal.open();
  try {
    const packet = db.stage(p.identity, p.business, p.intent, "confirm", "start", (r) => {
      // Only a first confirmation needs a fresh plan. A lost reply may be recovered after its deadline.
      if (p.plan.deadline !== null && Date.parse(p.plan.deadline) <= Date.now()) throw Error("PLAN_EXPIRED");
      return {
        method: "POST",
        path,
        body: p.plan.confirmation,
        proof: signedBody(c, "transaction.confirm", confirmDomain, p.plan.confirmation, stageReplay(r)),
      };
    });
    requireWire(packet.path === path && packet.body.equals(p.plan.confirmation));
    const deliver = (proof: Buffer) => requestJson(
      { ...connection(c.config.socket), path, method: "POST", headers: { "Content-Type": "application/json" } },
      "NODE_UNAVAILABLE",
      JSON.stringify({ body: packet.body.toString("base64"), proof: proof.toString("base64") }),
      65536, 60000, asyncMode ? 202 : 200,
    );
    let out: unknown;
    if (packet.receipt) {
      const receipt = JSON.parse(packet.receipt.toString()) as { state: string; request_id: string };
      if (!asyncMode) return receipt;
      const view = await transactionView(c, p);
      if (view.next_action !== "confirm_original_plan") return {...receipt,view};
      out = await deliver(signedBody(c, "transaction.confirm", confirmDomain, packet.body, freshReplay()));
    } else {
      out = await postStage(c, packet, "transaction.confirm", confirmDomain, deliver);
    }
    requireWire(
      record(out) &&
        out.request_id === p.plan.job &&
        out.confirmation_committed === true &&
        typeof out.state === "string",
    );
    if (out.error) throw nodeRejection(out);
    if (asyncMode) requireWire(out.state === "ACCEPTED");
    const summary = { request_id: p.plan.job, state: out.state, authorization_status: out.authorization_status };
    // A retry can observe a later state. The immutable evidence is the accepted job and proof.
    db.acknowledge(
      packet.request,
      Buffer.from(JSON.stringify({ request_id: p.plan.job, state: "CONFIRMATION_COMMITTED" })),
    );
    return summary;
  } catch (error) {
    if (error instanceof NodeRejection) error.requestId = p.plan.job;
    throw error;
  } finally {
    db.close();
  }
}
