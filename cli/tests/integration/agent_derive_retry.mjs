import assert from "node:assert/strict";
import { once } from "node:events";
import http from "node:http";
import { join } from "node:path";
import { publicIdentity } from "../../agent/dist/identity/envelope.js";
import { encode } from "../../agent/dist/protocol/wire.js";
import { RequestJournal } from "../../agent/dist/state/requests.js";
import { sendPacket, signedCall, signedPacket } from "../../agent/dist/walletd/signed.js";

const call = {kind:"address.derive",chain:"1"};

// Save a real signed packet with a test-controlled validity window before any socket I/O.
async function stageDerivation(key,scope,business,issued,expires) {
  const journalScope = {...scope,keyId:publicIdentity(key).key_id};
  const intent = encode([call.kind,call.chain]);
  const db = await RequestJournal.open();
  try {
    return db.stage(journalScope,business,intent,call.kind,"start",replay =>
      signedPacket(key,scope,{...replay,issued,expires},call));
  } finally { db.close(); }
}

export async function resumeUnsent(key,scope,socket) {
  const now = Date.now();
  const packet = await stageDerivation(key,scope,"derive-unsent",now-10_000,now-5_000);
  const result = await signedCall(key,scope,socket,"derive-unsent",call,true);
  assert.equal(result.operation_id,packet.request);
  return result;
}

export async function dropDeriveReply(key,scope,socket) {
  const issued = Date.now(), expires = issued + 5000;
  await stageDerivation(key,scope,"derive-first",issued,expires);
  const proxySocket = join(process.env.XDG_DATA_HOME,"drop.sock");
  let committed, upstreamError;
  const proxy = http.createServer(async (req,res) => {
    try {
      const chunks = [];
      for await (const chunk of req) chunks.push(chunk);
      const {body,proof} = JSON.parse(Buffer.concat(chunks).toString());
      committed = await sendPacket(socket,{method:req.method,path:req.url,
        body:Buffer.from(body,"base64"),proof:Buffer.from(proof,"base64")});
    } catch (error) { upstreamError = error; }
    finally { res.destroy(); }
  });
  proxy.listen(proxySocket);
  await once(proxy,"listening");
  try {
    await assert.rejects(signedCall(key,scope,proxySocket,"derive-first",call,true),/NODE_UNAVAILABLE/);
    if (upstreamError) throw upstreamError;
    assert.equal(committed.wallet_id,scope.wallet);
    return {...committed,expires};
  } finally { await new Promise(resolve => proxy.close(resolve)); }
}
