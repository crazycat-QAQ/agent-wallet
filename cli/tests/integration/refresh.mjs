import assert from "node:assert/strict";
import crypto from "node:crypto";
import {mock} from "node:test";
import {syncBuiltinESMExports} from "node:module";
import {readFileSync,writeFileSync} from "node:fs";
import {setTimeout as delay} from "node:timers/promises";
import {Vault} from "../../owner/dist/state/vault.js";
import {target} from "../../owner/dist/nodes/registry.js";
import {backupCheck as clientCheck} from "../../owner/dist/wallets/backup-check.js";
import {notifications} from "../../owner/dist/wallets/notifications.js";
import {unlockMPC} from "../../owner/dist/wallets/mpc-unlock.js";
import {renewBinding} from "../../owner/dist/wallets/renew-binding.js";
import {refresh} from "../../owner/dist/wallets/refresh.js";
process.umask(0o077);
const f=JSON.parse(readFileSync(process.argv[2]));
const seed=crypto.createPrivateKey({format:"der",type:"pkcs8",key:Buffer.concat([Buffer.from("302e020100300506032b657004220420","hex"),Buffer.alloc(32,43)])});
mock.method(crypto,"generateKeyPairSync",()=>({privateKey:seed}));syncBuiltinESMExports();
const v=new Vault(Buffer.from("test owner password"),true);mock.restoreAll();syncBuiltinESMExports();
try {
  for(const [i,node] of f.nodes.entries()){
    const alias=i?"B":"A",raw=JSON.stringify({pin:node.pin,endpoint:node.url,ca:readFileSync(node.ca,"utf8")});
    writeFileSync(target(alias),raw);v.set("registration/"+alias,crypto.createHash("sha256").update(raw).digest("hex"));
    v.set("head/"+node.pin.environment+"/"+node.pin.instance_id,{sequence:node.sequence,hash:node.hash});
    const {backupCheck}=await import("./backup_check.mjs");
    await backupCheck(v,alias,f.wallet,node.wallet_version,node.backup,f.source,Buffer.alloc(32,i?87:18));
    v.saveRecoveryKey(node.pin,f.wallet,f.task,Buffer.alloc(32,i?87:18));
  }
  v.set("task/"+f.task,{wallet:f.wallet,id:f.task,aliases:["A","B"],pair:{id:f.pair},binding:{wire:f.binding,expires:f.expires},body:f.body});
  for(const [i,n] of f.nodes.entries())v.set("commit/"+f.task+"/"+(i?"B":"A"),{commit:{config:f.source,root:f.root,chain:f.chain,backup:n.backup}});
  v.set("complete/"+f.task,{state:"CREATE_COMMITTED",config:f.source});
  const unlockOptions={task:f.task,node:"A",operation:"before-refresh"};
  for(const [i,{pin}] of f.nodes.entries()){
    v.set("wallet-password/"+pin.environment+"/"+pin.instance_id+"/"+f.wallet,{version:"1",remember:true,value:Buffer.from(i?"test wallet B":"test wallet A").toString("base64")});
  }
  const originalLease=await unlockMPC(v,f.wallet,unlockOptions);
  assert.equal(originalLease.active_config_id,f.source);
  const opts={task:f.task,operation:"dual-check","wallet-version":String(f.nodes[0].wallet_version)};
  const tls=(await import("node:https")).default,request=tls.request;
  try{
    tls.request=function(o,cb){if(o.port!==new URL(f.nodes[1].url).port||!o.path.endsWith(":mpc-verify-backup"))return request.call(this,o,cb);
      return request.call(this,o,res=>{res.destroy(Error("LOST_RESPONSE"));cb(res)});};
    const partial=await clientCheck(v,"verify-backup",f.wallet,opts);
    assert.equal(partial.nodes[0].result?.result?.state,"VERIFIED",JSON.stringify(partial));
    assert.equal(partial.nodes[1].state,"UNCONFIRMED");
  }finally{tls.request=request;}
  const reconciled=await clientCheck(v,"backup-status",f.wallet,opts);
  assert.ok(reconciled.nodes.every(n=>n.result?.result?.state==="VERIFIED"),JSON.stringify(reconciled));
  const inbox=await notifications(v,f.wallet,{task:f.task});
  assert.ok(inbox.nodes.every(n=>n.state==="VERIFIED"),JSON.stringify(inbox));
  const nextPage=await notifications(v,f.wallet,{task:f.task});assert.ok(nextPage.nodes.every(n=>n.events.length===0));
  let pendingRefresh;
  try {
    tls.request=function(o,cb){if(o.path.endsWith(":refresh"))throw Error("REFRESH_DELIVERY_OFFLINE");return request.call(this,o,cb);};
    pendingRefresh=await refresh(v,"refresh",f.wallet,{task:f.task});
  } finally {tls.request=request;}
  assert.equal(pendingRefresh.state,"PENDING");
  assert.ok(pendingRefresh.nodes.every(n=>n.reason==="REFRESH_DELIVERY_OFFLINE"),JSON.stringify(pendingRefresh));
  const early={task:f.task,operation:"binding-during-refresh","expires-at":String(f.expires+300000)};
  await assert.rejects(renewBinding(v,f.wallet,early),{message:"REFRESH_PENDING"});
  const start=await refresh(v,"refresh",f.wallet,{task:f.task});
  assert.equal(start.session_id,pendingRefresh.session_id);
  const originalGrant = v.get("refresh/" + start.session_id);
  async function readUntil(owner, view, deadline) {
    while (view.state === "PENDING" && Date.now() < deadline) {
      await delay(200);
      view = await refresh(owner, "refresh-status", f.wallet, {}, start.session_id);
      assert.equal(view.session_id, start.session_id);
    }
    return view;
  }

  // The first minute observes the Owner's command, while both nodes keep running F1.
  const first = await readUntil(v, start, Math.min(Date.now() + 60000, originalGrant.expires));
  if (first.state === "PENDING") {
    assert.equal(v.get("refresh-current/" + f.task), start.session_id);
    const [a, b] = first.nodes;
    assert.deepEqual([a.alias, b.alias], ["A", "B"]);
    assert.match(a.descriptor, /^[a-f0-9]{64}$/);
    assert.equal(b.descriptor, a.descriptor);
    const common = Math.min(a.records.length, b.records.length);
    assert.deepEqual(a.records.slice(0, common), b.records.slice(0, common));
    for (const node of first.nodes) {
      if (node.records.length === 0) assert.equal(node.active, f.source);
    }
  } else {
    assert.equal(first.state, "COMPLETE", JSON.stringify(first));
  }

  // Reopen the saved Owner identity and read the same F1 under its original signed deadline.
  const returningOwner = new Vault(Buffer.from("test owner password"), false);
  let status;
  try {
    const saved = returningOwner.get("refresh/" + start.session_id);
    assert.ok(saved.id === start.session_id && saved.proof === originalGrant.proof);
    assert.equal(saved.expires, originalGrant.expires);
    const resumed = await refresh(returningOwner, "refresh-status", f.wallet, {}, saved.id);
    assert.equal(resumed.session_id, start.session_id);
    status = await readUntil(returningOwner, resumed, saved.expires);
  } finally {
    returningOwner.close();
  }
  assert.equal(status.state, "COMPLETE", JSON.stringify(status));
  assert.equal(status.nodes[0].records.length,6);assert.equal(status.nodes[1].records.length,6);
  assert.notEqual(v.get("active-config/"+f.task).config,f.source);
  for(const node of ["A","B"]){
    const lease=await unlockMPC(v,f.wallet,{task:f.task,node,operation:"unlock-refreshed-"+node});
    assert.equal(lease.active_config_id,status.completed_config);
  }
  let legacy;
  try {
    tls.request=function(o,cb){if(o.path.endsWith(":refresh"))throw Error("REFRESH_DELIVERY_OFFLINE");return request.call(this,o,cb);};
    legacy=await refresh(v,"refresh",f.wallet,{task:f.task});
  } finally {tls.request=request;}
  assert.equal(legacy.state,"PENDING");
  // Recreate a pre-fix vault: an already signed, undelivered refresh did not exclude a renewal.
  const refreshSlot="refresh-current/"+f.task;
  assert.equal(v.get(refreshSlot),legacy.session_id);v.remove(refreshSlot);
  const renewal={task:f.task,operation:"renew-pair-binding","expires-at":String(f.expires+600000)};
  const abandoned={...renewal,operation:"inspect-before-offline"};
  try {
    tls.request=function(o,cb){if(o.port===new URL(f.nodes[1].url).port)throw Error("B_OFFLINE");return request.call(this,o,cb);};
    assert.equal((await renewBinding(v,f.wallet,abandoned)).state,"INSPECTION_PENDING");
  } finally {tls.request=request;}
  // Older vaults took the task-wide lock even for the read-only inspection.
  v.set("binding-renewing/"+f.task,abandoned.operation);
  await assert.rejects(renewBinding(v,f.wallet,{...renewal,operation:"a".repeat(128)}),/INVALID_ID/);
  assert.equal(v.get("binding-renewal/"+"a".repeat(128)),undefined);
  let deliveries=0;
  try {
    tls.request=function(o,cb){
      if(o.port===new URL(f.nodes[0].url).port && o.path==="/v1/admin/peer-control" && ++deliveries===3)throw Error("A_OFFLINE");
      return request.call(this,o,cb);
    };
    const partial=await renewBinding(v,f.wallet,renewal);
    assert.equal(partial.state,"COMMIT_PENDING",JSON.stringify(partial));
    assert.equal(partial.nodes[1].state,"CONFIRMED",JSON.stringify(partial));
  } finally {tls.request=request;}
  await assert.rejects(renewBinding(v,f.wallet,{...renewal,operation:"competing-write"}),/BINDING_RENEWAL_PENDING/);
  await assert.rejects(refresh(v,"refresh",f.wallet,{task:f.task}),{message:"BINDING_RENEWAL_PENDING"});
  const completed=await renewBinding(v,f.wallet,renewal);
  assert.equal(completed.state,"COMPLETE",JSON.stringify(completed));
  assert.equal(completed.version,2);
  v.set(refreshSlot,legacy.session_id);
  const lockedEvidence=await refresh(v,"refresh-status",f.wallet,{},legacy.session_id);
  assert.equal(lockedEvidence.state,"PENDING");
  assert.equal(v.get(refreshSlot),legacy.session_id);
  for(const node of ["A","B"]){
    const lease=await unlockMPC(v,f.wallet,{task:f.task,node,operation:"unlock-renewed-"+node});
    assert.equal(lease.active_config_id,status.completed_config);
  }
  try {
    tls.request=function(o,cb){if(o.port===new URL(f.nodes[1].url).port)throw Error("B_OFFLINE");return request.call(this,o,cb);};
    assert.equal((await refresh(v,"refresh-status",f.wallet,{},legacy.session_id)).state,"PENDING");
    assert.equal(v.get(refreshSlot),legacy.session_id);
  } finally {tls.request=request;}
  const retired=await refresh(v,"refresh-status",f.wallet,{},legacy.session_id);
  assert.equal(retired.state,"SUPERSEDED",JSON.stringify(retired));
  assert.ok(retired.nodes.every(n=>n.state==="VERIFIED_ABSENT"));
  assert.equal(v.get(refreshSlot),undefined);
  assert.deepEqual(await refresh(v,"refresh-status",f.wallet,{},legacy.session_id),retired);
  const originalRefresh=await refresh(v,"refresh-status",f.wallet,{},start.session_id);
  assert.equal(originalRefresh.state,"COMPLETE",JSON.stringify(originalRefresh));
  assert.equal(originalRefresh.completed_config,v.get("active-config/"+f.task).config);
  assert.deepEqual(await unlockMPC(v,f.wallet,unlockOptions),originalLease);
  const inboxAfterRenewal=await notifications(v,f.wallet,{task:f.task});
  assert.ok(inboxAfterRenewal.nodes.every(n=>n.state==="VERIFIED"),JSON.stringify(inboxAfterRenewal));
  await checkUnlockRetry(v);
}finally{v.close();}

async function checkUnlockRetry(v) {
  const requested={task:f.task,node:"A",seconds:"86400"};
  const corrected={...requested,seconds:"36000"};
  const pendingFor=({pin})=>v.get("head/"+pin.environment+"/"+pin.instance_id).pending;
  await assert.rejects(unlockMPC(v,f.wallet,requested),{message:"NODE_REJECTED_INVALID_ARGUMENT",seconds:86400});
  const pending=pendingFor(f.nodes[0]);
  await assert.rejects(unlockMPC(v,f.wallet,corrected),
    {message:"UNLOCK_OPERATION_CONFLICT",seconds:86400,expires:v.get(pending.intent).expires});
  assert.deepEqual(pendingFor(f.nodes[0]),pending);

  // Backdate only B's original command at reservation. All reads use the real clock.
  const now=Date.now, transaction=v.transaction;
  const clock=mock.method(v,"transaction",fn=>{
    const time=mock.method(Date,"now",()=>now()-301000);
    try {return transaction.call(v,fn)} finally {time.mock.restore()}
  });
  try {
    await assert.rejects(unlockMPC(v,f.wallet,{...requested,node:"B"}),{message:"NODE_REJECTED_AUTHENTICATION_EXPIRED"});
  } finally {clock.mock.restore()}
  const old=pendingFor(f.nodes[1]).intent;
  const operation=old.split("/").at(-1);
  await assert.rejects(unlockMPC(v,f.wallet,{...corrected,node:"B",operation}),{message:"UNLOCK_OPERATION_CONFLICT"});
  const lease=await unlockMPC(v,f.wallet,{...corrected,node:"B"});
  assert.equal(lease.state,"LEASE_ISSUED");
  assert.notEqual(lease.operation_id,operation);
  assert.equal(v.get(old).retired,true);
  assert.equal(pendingFor(f.nodes[1]),undefined);
  assert.deepEqual(pendingFor(f.nodes[0]),pending);
}
