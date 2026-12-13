import assert from "node:assert/strict";
import test from "node:test";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
const cli = promisify(execFile);
const journal = new URL("../dist/state/requests.js",import.meta.url).href;
test("separate processes retain one pending operation, exact bytes and per-stage receipts",async t => {
  const dir = await mkdtemp(join(tmpdir(),"w1-journal-"));
  t.after(() => rm(dir,{recursive:true,force:true}));
  const worker = `
    import { RequestJournal } from ${JSON.stringify(journal)};
    const [phase, business, intent, key, mode, ack] = process.argv.slice(1);
    const db = await RequestJournal.open();
    const scope = {environment:"test",instance:"A",wallet:"W1",agent:"agent1",credential:1n,keyId:key.repeat(64)};
    try {
      const p = db.stage(scope,business,Buffer.from(intent),phase,mode,r=>({method:"POST",path:"/test",
        body:Buffer.from(JSON.stringify(r,(_,v)=>typeof v==="bigint"?v.toString():v)),proof:Buffer.from(r.message)}));
      if(ack==="yes") db.acknowledge(p.request,Buffer.from("receipt"));
      console.log(p.body.toString());
    } finally { db.close(); }`;
  const run = async (phase="prepare", biz="invoice-27", intent="W1/send/0.05", key="1", mode="start", ack="no") =>
    JSON.parse((await cli(process.execPath,["--input-type=module","-e",worker,phase,biz,intent,key,mode,ack],
      {env:{...process.env,XDG_DATA_HOME:dir}})).stdout);
  const [p,q] = await Promise.all([run(),run()]);
  assert.deepEqual(p,q);
  assert.equal(p.sequence,"1");
  assert.equal((await run("prepare","independent")).sequence,"1");
  await assert.rejects(run("confirm"),/REQUEST_PENDING/);
  await assert.rejects(run("prepare","invoice-27","W1/send/0.06"),/IDEMPOTENCY_CONFLICT/);
  await assert.rejects(run("prepare","invoice-27",undefined,"2","resume"),/REQUEST_IDENTITY_CHANGED/);
  await assert.rejects(run("prepare","unknown",undefined,undefined,"resume"),/REQUEST_EVIDENCE_MISSING/);
  assert.deepEqual(await run("prepare",undefined,undefined,undefined,"resume","yes"),p);
  const confirm = await run("confirm",undefined,undefined,undefined,"start","yes");
  const report = await run("report");
  assert.equal(confirm.session,p.session);
  assert.equal(report.sequence,"3");
  assert.equal(new Set([p.idempotency,confirm.idempotency,report.idempotency]).size,3);
});

test("concurrent renewals persist one replacement proof across a crash and can renew again", async t => {
  const dir = await mkdtemp(join(tmpdir(),"derive-renew-"));
  t.after(() => rm(dir,{recursive:true,force:true}));
  const worker = `
    import { RequestJournal } from ${JSON.stringify(journal)};
    import { randomUUID } from "node:crypto";
    const [mode,observed] = process.argv.slice(1);
    const db = await RequestJournal.open();
    const scope = {environment:"test",instance:"A",wallet:"W1",agent:"k1",credential:1n,keyId:"1".repeat(64)};
    try {
      const p = db.stage(scope,"derive-first",Buffer.from("chain-1"),"address.derive",mode==="start"?"start":"resume",
        () => ({method:"POST",path:"/derive",body:Buffer.from("body"),proof:Buffer.from("original")}));
      const proof = mode==="renew" ? db.renewDerivation(p.request,Buffer.from(observed),()=>Buffer.from(randomUUID())) : p.proof;
      console.log(JSON.stringify({operation:p.request,proof:proof.toString()}));
    } finally { db.close(); }`;
  const run = async (mode, observed="") => JSON.parse((await cli(process.execPath,
    ["--input-type=module","-e",worker,mode,observed],{env:{...process.env,XDG_DATA_HOME:dir}})).stdout);
  const original = await run("start");
  const [a,b] = await Promise.all([run("renew",original.proof),run("renew",original.proof)]);
  assert.deepEqual(a,b);
  assert.equal(a.operation,original.operation);
  assert.notEqual(a.proof,original.proof);
  assert.deepEqual(await run("resume"),a);
  const next = await run("renew",a.proof);
  assert.notEqual(next.proof,a.proof);
  assert.deepEqual(await run("renew",original.proof),next);
  assert.deepEqual(await run("resume"),next);
});
