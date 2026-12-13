// Exercise A's ownership check independently of the CLI's per-identity journal.
import assert from "node:assert/strict";
import { context } from "../../agent/dist/commands/chain.js";
import { publicIdentity } from "../../agent/dist/identity/envelope.js";
import { RequestJournal } from "../../agent/dist/state/requests.js";
import { replacementDomain, unpackPrepare, replacementTarget } from "../../agent/dist/protocol/replacement.js";
import { signedBody, freshReplay } from "../../agent/dist/walletd/query.js";
import { agentPost } from "../../agent/dist/walletd/agent-challenge.js";

const [action, argument] = process.argv.slice(2);
const c = await context(new Map());
if (action === "read-body") {
  const db = await RequestJournal.open();
  try {
    const payment = db.payment({ ...c.scope, keyId: publicIdentity(c.key).key_id }, undefined, argument);
    console.log(payment.intent.get(1).toString("base64"));
  } finally { db.close(); }
} else {
  assert.equal(action, "check-new-binding");
  const body = Buffer.from(argument, "base64");
  const target = replacementTarget(unpackPrepare(body).variant);
  assert.equal(target.action, "transaction.cancel-own");
  const proof = signedBody(c, target.action, replacementDomain, body, freshReplay());
  await assert.rejects(
    agentPost(c.config.socket, "/v1/transactions/" + target.source + ":cancel", {
      body: argument, proof: proof.toString("base64")
    }),
    error => ["AUTHORIZATION_DENIED", "SCOPE_MISMATCH"].includes(error.walletdCode)
  );
}
