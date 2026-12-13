import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import test from "node:test";
import { NodeRejection } from "../dist/commands/output.js";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { RequestJournal } from "../dist/state/requests.js";
import { confirm } from "../dist/commands/confirm.js";
import { decode, encode, fields } from "../dist/protocol/wire.js";
import { signedBody } from "../dist/walletd/query.js";
import { postStage, stageReplay } from "../dist/walletd/retry.js";

test("expired payment proofs keep their operation and leave the next stage free to start", async () => {
  const c = { key: generateKeyPairSync("ed25519").privateKey,
    scope: { environment: "test", instance: "A", wallet: "W1", agent: "K1", credential: 1n } };
  const body = Buffer.from("payment fixture");
  const action = "transaction.prepare", domain = "agent-wallet/evm-transaction-intent/v1";
  const ids = { request: "R9", idempotency: "I9" };
  const first = stageReplay(ids);
  const proof = signedBody(c, action, domain, body, first);
  let calls = 0;
  const recovered = await postStage(c, { body, proof }, action, domain, async p => {
    if (++calls === 1) throw new NodeRejection("AUTHENTICATION_EXPIRED");
    return decode(p, 65536).get(1);
  });
  assert.equal(recovered.get(4).get(1), "R9");
  assert.equal(recovered.get(4).get(2), "I9");
  assert.notEqual(recovered.get(3).get(2), first.session);
  assert.equal(recovered.get(3).get(3), 1);
  const next = stageReplay({ request: "C9", idempotency: "confirm9" });
  assert.notEqual(next.session, first.session);
  assert.equal(next.sequence, 1n);
});

test("an expired plan cannot start confirmation, but an earlier confirmation receipt is recoverable", async t => {
  const dir = await mkdtemp(join(tmpdir(), "w1-confirm-"));
  const oldDir = process.env.XDG_DATA_HOME;
  process.env.XDG_DATA_HOME = dir;
  t.after(async () => {
    if (oldDir === undefined) delete process.env.XDG_DATA_HOME;
    else process.env.XDG_DATA_HOME = oldDir;
    await rm(dir, { recursive: true, force: true });
  });
  const identity = { environment: "test", instance: "A", wallet: "W1", agent: "K1", credential: 1n, keyId: "1".repeat(64) };
  const c = { wallet: { mode: "local_hd" } };
  const intent = encode(fields(Buffer.from("intent"), "from", "local_hd", false));
  const p = { identity, business: "invoice-9", intent, plan: {
    job: "R9", deadline: "2020-01-01T00:00:00.000000000Z", confirmation: Buffer.from("original terms"),
  }};
  const db = await RequestJournal.open();
  try {
    const packet = { method: "POST", path: "/v1/transactions:prepare", body: intent, proof: Buffer.from("proof") };
    const first = db.stage(identity, p.business, intent, "prepare", "start", () => packet);
    db.acknowledge(first.request, Buffer.from('{"request_id":"R9"}'));
    await assert.rejects(confirm(c, p), /PLAN_EXPIRED/);
    assert.equal(db.payment(identity, undefined, "R9").confirmStarted, false);

    const prior = db.stage(identity, p.business, intent, "confirm", "start", () => ({
      ...packet, path: "/v1/transactions/R9:confirm", body: p.plan.confirmation,
    }));
    const receipt = { state: "CONFIRMATION_COMMITTED", request_id: "R9" };
    db.acknowledge(prior.request, Buffer.from(JSON.stringify(receipt)));
    assert.deepEqual(await confirm(c, p), receipt);
    assert.equal(db.payment(identity, undefined, "R9").confirmStarted, true);
  } finally {
    db.close();
  }
});

test("journal lookups isolate the selected identity and skip unrelated damaged receipts", async t => {
  const dir = await mkdtemp(join(tmpdir(),"w1-lookup-")), old = process.env.XDG_DATA_HOME;
  process.env.XDG_DATA_HOME=dir;
  t.after(async()=>{
    if (old === undefined) delete process.env.XDG_DATA_HOME; else process.env.XDG_DATA_HOME=old;
    await rm(dir,{recursive:true,force:true});
  });
  const db=await RequestJournal.open();
  const scope={environment:"test",instance:"A",wallet:"W1",agent:"K1",credential:1n,keyId:"1".repeat(64)};
  const intent=encode(fields(Buffer.from("intent"),"from","local_hd",false));
  const record=(business, json)=>{
    const p=db.stage(scope,business,intent,"prepare","start",()=>({
      method:"POST",path:"/v1/transactions:prepare",body:intent,proof:Buffer.from("proof"),
    }));
    if (json) db.acknowledge(p.request,Buffer.from(json));
  };
  try {
    record("a","truncated");
    record("b",'{"request_id":"R90","memo":"R9"}');
    record("c",'{"plan":"legacy", "request_id": "R9"}');
    record("d");
    assert.equal(db.payment(scope,undefined,"R9").business,"c");
    assert.equal(db.payment(scope,"c").receipt.request_id,"R9");
    assert.equal(db.payment(scope,"d").receipt,undefined);
    assert.throws(()=>db.payment(scope,"b","R9"),/REQUEST_EVIDENCE_MISSING/);
    for(const change of [{credential:2n},{keyId:"2".repeat(64)},{agent:"K2"},{instance:"A2"},{wallet:"W2"}]) {
      assert.throws(()=>db.payment({...scope,...change},"c"),/REQUEST_EVIDENCE_MISSING/);
      assert.throws(()=>db.payment({...scope,...change},undefined,"R9"),/REQUEST_EVIDENCE_MISSING/);
    }
  } finally {db.close();}
});
