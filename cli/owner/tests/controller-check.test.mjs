import test from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { checkFormerLocals } from "../dist/nodes/command-progress.js";
import { map } from "../dist/protocol/binding.js";
import { hash } from "../dist/protocol/wire.js";
import { checkHandover, exportHandover, importHandover } from "../dist/state/handover.js";
import { rotateOwner } from "../dist/state/rotation.js";
import { Vault } from "../dist/state/vault.js";

function fixture(t) {
  const root=mkdtempSync(join(tmpdir(),"aw-control-")), socket=join(root,"s");
  const saved=process.env.XDG_DATA_HOME, mask=process.umask(0o077);
  process.env.XDG_DATA_HOME=root;
  const pass=randomBytes(32), transfer=randomBytes(32), db=join(root,"initial.sqlite");
  const v=new Vault(pass,true,db), other=new Vault(pass,false,db);
  const pin={environment:"test",role:"local",instance_id:"A"};
  const registration=Buffer.from(JSON.stringify({pin,endpoint:"unix://"+socket}));
  v.set("registration/A",hash("",registration).toString("hex"));
  v.set("registration-current/A",registration.toString("base64"));
  const head={sequence:2,hash:"01".repeat(32)};
  v.set("head/test/A",head);
  v.set("recovery/REC1",{oldLocal:"A",wallet:"W1",freeze:{Environment:"test"}});
  const sent=[];
  const reply={head_sequence:String(head.sequence),head_hash:head.hash};
  const server=createServer(async(req,res)=>{
    const chunks=[];
    for await(const chunk of req)chunks.push(chunk);
    sent.push(req.url);
    if(req.url!=="/v1/admin/owner:command-progress"){res.writeHead(503).end("{}");return;}
    const packet=JSON.parse(Buffer.concat(chunks).toString());
    const body=map(Buffer.from(packet.body,"base64"));
    res.end(JSON.stringify({...pin,query_id:body.get(7),owner_version:"1",record_version:"1",...reply}));
  });
  t.after(async()=>{
    if(server.listening)await new Promise(resolve=>server.close(resolve));
    v.close();other.close();
    if(saved===undefined)delete process.env.XDG_DATA_HOME;else process.env.XDG_DATA_HOME=saved;
    process.umask(mask);
    rmSync(root,{recursive:true,force:true});
  });
  return {v,other,root,pass,transfer,head,reply,server,sent,
    start:()=>new Promise((resolve,reject)=>server.once("error",reject).listen(socket,resolve)),
    complete:()=>{for(const alias of ["A2","B"])v.set("recovered-wallet/test/"+alias+"/W1",{source:"A"});}};
}

test("former Local progress must still match when handover stops the controller",async t=>{
  const {v,other,root,pass,transfer,head,reply,server,sent,start,complete}=fixture(t);
  const archive=join(root,"transfer");
  const before=await checkFormerLocals(v);
  assert.deepEqual(before,[]); // A freeze alone preserves ordinary offline handover.
  complete();
  assert.throws(()=>exportHandover(v,archive,transfer,before),/REPLACED_LOCAL_UNCONFIRMED/);
  await assert.rejects(checkFormerLocals(v),/REPLACED_LOCAL_UNCONFIRMED/);
  await start();
  reply.head_hash="02".repeat(32);
  await assert.rejects(checkFormerLocals(v),/REPLACED_LOCAL_UNCONFIRMED/);
  reply.head_hash=head.hash;
  const initial=await checkFormerLocals(v);
  assert.equal(sent.length,2); // Both completion receipts describe a single old A.
  other.set("head/test/A",{...head,pending:{hash:"03".repeat(32),intent:"task"}});
  assert.throws(()=>exportHandover(v,archive,transfer,initial),/REPLACED_LOCAL_UNCONFIRMED/);
  assert.equal(existsSync(archive),false);
  v.assertCurrentSigner();
  reply.head_sequence="3";reply.head_hash="03".repeat(32);
  const checked=await checkFormerLocals(v);
  assert.equal(exportHandover(v,archive,transfer,checked).state,"EXPORTED");
  await new Promise(resolve=>server.close(resolve));
  assert.equal(exportHandover(v,join(root,"retry"),transfer).state,"EXPORTED");
  assert.throws(()=>v.assertCurrentSigner(),/OLD_OWNER_STOPPED/);
  assert.deepEqual(importHandover(archive,transfer,pass).nodes,["A"]);
  const next=new Vault(pass,false);
  try {
    const result=await checkHandover(next);
    assert.equal(result.state,"PENDING");
    assert.equal(result.nodes[0].state,"UNCONFIRMED");
    await start();
    assert.equal((await checkHandover(next)).state,"READY");
  } finally {next.close();}
});

test("an ordinary offline node still allows handover",async t=>{
  const {v,root,transfer}=fixture(t);
  const checked=await checkFormerLocals(v);
  assert.equal(exportHandover(v,join(root,"export"),transfer,checked).state,"EXPORTED");
});

test("an ordinary offline node still allows the start of a rotation",async t=>{
  const {v}=fixture(t);
  const rotation=await rotateOwner(v,"O2");
  assert.equal(rotation.state,"PENDING");
  assert.equal(v.get("rotation/active").operation,"O2");
});

test("rotation preflight never creates a candidate for an unreachable replaced Local or blocks retries",async t=>{
  const {v,other,head,server,start,complete}=fixture(t);
  complete();
  await assert.rejects(rotateOwner(v,"O2"),/REPLACED_LOCAL_UNCONFIRMED/);
  assert.equal(v.get("rotation/active"),undefined);
  v.assertCurrentSigner();
  await start();
  server.once("request",()=>other.set("head/test/A",{...head,hash:"04".repeat(32)}));
  await assert.rejects(rotateOwner(v,"O2"),/REPLACED_LOCAL_UNCONFIRMED/);
  assert.equal(v.get("rotation/active"),undefined);
  other.set("head/test/A",head);
  assert.equal((await rotateOwner(v,"O2")).state,"PENDING");
  const original=v.get("rotation/active");
  assert.equal(original.operation,"O2");
  await new Promise(resolve=>server.close(resolve));
  assert.equal((await rotateOwner(v,"O2")).state,"PENDING");
  assert.deepEqual(v.get("rotation/active"),original);
});
