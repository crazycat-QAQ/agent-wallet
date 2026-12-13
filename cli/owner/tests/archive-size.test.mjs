import test from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { mkdtempSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Vault,publicKey } from "../dist/state/vault.js";
import { exportHandover, importHandover } from "../dist/state/handover.js";
import { recoveryKeys } from "../dist/state/recovery-keys.js";
import { encode } from "../dist/protocol/wire.js";

test("bounded canonical encoding fails closed when the encoder reaches backpressure",()=>{
  const data=Array.from({length:10},(_,i)=>[String(i),Buffer.alloc(40,i)]);
  const raw=encode(data);
  assert.deepEqual(encode(data,raw.length),raw);
  assert.throws(()=>encode(data,raw.length-1,"MIGRATION_TOO_LARGE"),/MIGRATION_TOO_LARGE/);
  assert.throws(()=>encode(data,100,"RECOVERY_ARCHIVE_TOO_LARGE"),/RECOVERY_ARCHIVE_TOO_LARGE/);
});

test("large Owner migrations and recovery archives round-trip every row beyond 512 KiB",t=>{
  const mask=process.umask(0o077),home=process.env.XDG_DATA_HOME,dir=mkdtempSync(join(tmpdir(),"aw-archive-"));
  process.env.XDG_DATA_HOME=dir;
  const pass=randomBytes(32),migration=randomBytes(32),backup=randomBytes(32);
  const source=new Vault(pass,true,join(dir,"source.sqlite"));
  t.after(()=>{
    source.close();
    if(home===undefined)delete process.env.XDG_DATA_HOME;else process.env.XDG_DATA_HOME=home;
    process.umask(mask);
    rmSync(dir,{recursive:true,force:true});
  });
  const node={environment:"test",instance_id:"B"};
  const rows=Array.from({length:200},()=>randomBytes(6144).toString("base64"));
  const keys=Array.from({length:2300},()=>randomBytes(32));
  const wallet="W".repeat(100),operation=i=>"CREATE".repeat(15)+i;
  source.transaction(()=>{
    rows.forEach((value,i)=>source.set("history/"+i,value));
    keys.forEach((key,i)=>source.saveRecoveryKey(node,wallet,operation(i),key));
  });
  const archive=join(dir,"offline"),handover=join(dir,"handover");
  assert.equal(recoveryKeys(source,"export",archive,backup).count,keys.length);
  assert.ok(statSync(archive).size>512*1024);
  assert.throws(()=>exportHandover(source,join(dir,"missing","file"),migration),{code:"ENOENT"});
  source.assertCurrentSigner();
  assert.equal(exportHandover(source,handover,migration).state,"EXPORTED");
  assert.ok(statSync(handover).size>512*1024);
  assert.throws(()=>source.assertCurrentSigner(),/OLD_OWNER_STOPPED/);
  assert.equal(importHandover(handover,migration,pass).state,"IMPORTED");
  const target=new Vault(pass,false);
  try{
    assert.deepEqual(publicKey(target.identity),publicKey(source.identity));
    rows.forEach((value,i)=>assert.equal(target.get("history/"+i),value));
    assert.deepEqual(target.namesUnder("recovery-key/"),[]);
    assert.equal(recoveryKeys(target,"import",archive,backup).imported,keys.length);
    keys.forEach((key,i)=>assert.deepEqual(target.readRecoveryKey(node,wallet,operation(i)),key));
  }finally{target.close();}
});
