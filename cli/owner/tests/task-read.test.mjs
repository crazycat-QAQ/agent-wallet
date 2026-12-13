import test from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync, sign } from "node:crypto";
import { createServer } from "node:http";
import { mkdtempSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { Vault, keyId, publicKey } from "../dist/state/vault.js";
import { fields, encode, hash, signCommand, zero } from "../dist/protocol/wire.js";
import { map } from "../dist/protocol/binding.js";
import { ownerProofHash } from "../dist/wallets/receipts.js";
import { status } from "../dist/wallets/status.js";

test("interrupted task reads recover at each node's verified head and preserve undisplayed events", async t => {
  const root=mkdtempSync(join(tmpdir(),"aw-query-")),socket=join(root,"s");
  const v=new Vault(Buffer.from("test task reads"),true,join(root,"vault.sqlite"));
  const keys={A:generateKeyPairSync("ed25519").privateKey,B:generateKeyPairSync("ed25519").privateKey};
  const role=id=>id==="A"?"local":"policy";
  const task={id:"CREATE1",wallet:"W1",aliases:["A","B"],pair:{id:"pair"},kind:"WALLET_CREATE",
    proof:"AA==",digest:"21".repeat(32),binding:{keyRef:"K"}};
  const previous="10".repeat(32),progress={},reads={A:[],B:[]};
  const server=createServer(async(req,res)=>{
    const chunks=[];
    for await(const chunk of req)chunks.push(chunk);
    const packet=JSON.parse(Buffer.concat(chunks).toString()),msg=map(Buffer.from(packet.proof,"base64")).get(1);
    const q=map(Buffer.from(packet.body,"base64")),id=q.get(5),op=q.get(7);
    if(req.url==="/v1/admin/owner:command-progress"){
      res.end(JSON.stringify({query_id:op,instance_id:id,environment:"test",role:role(id),owner_version:"1",
        record_version:"1",observed_at_ms:Date.now(),...progress[id]}));
      return;
    }
    const events=q.get(3)==="task.events";
    reads[id].push({seq:msg.get(4),prev:msg.get(5).toString("hex"),action:q.get(3),
      cursor:events?Number(q.get(11).readBigUInt64BE()):null});
    const state=events?"TASK_EVENTS":"TASK_STATUS",src=ownerProofHash(packet.proof);
    const view={task_id:task.id,task_type:task.kind,owner_proof_hash:ownerProofHash(task.proof).toString("hex"),
      instance:id,phase:"KEYGEN_RUNNING",binding_cursor:6,mpc_cursor:0,binding_events:[{cursor:6}]};
    const payload=Buffer.from(JSON.stringify({hash:task.digest,state,version:1,payload:Buffer.from(JSON.stringify(view)).toString("base64")}));
    const now=Date.now(),recordDomain="agent-wallet/peer-control-record/v1",domain="agent-wallet/device-envelope/v1";
    const raw=encode(fields(recordDomain,1,id,"test","pair","PAIR_RUNTIME",task.id,1,zero,state,payload,src,now));
    const header=fields(1,domain,"test",fields("instance",id==="A"?"B":"A",""),"ed25519",
      keyId(publicKey(keys[id])),1,"peer.control.record.v1",hash(recordDomain+"\0",raw));
    const proof=fields(header,id,id,role(id),fields("test","test",1,now,now+60000),fields(op,src.toString("hex")));
    const signature=sign(null,hash(domain,encode(proof)),keys[id]);
    const receipt=Buffer.from(JSON.stringify({body:raw.toString("base64"),proof:encode(fields(proof,signature)).toString("base64")}));
    res.end(JSON.stringify({receipt:receipt.toString("base64")}));
  });
  t.after(async()=>{v.close();await new Promise(resolve=>server.close(resolve));rmSync(root,{recursive:true,force:true});});
  await new Promise((resolve,reject)=>server.once("error",reject).listen(socket,resolve));
  function seed(id,expires) {
    const buf=Buffer.alloc(16);buf.writeBigUInt64BE(5n);
    const raw=encode(fields("agent-wallet/peer-control/v1",1,"task.events","test",id,"pair","prior","W1",1,"",
      Buffer.concat([buf,Buffer.from(task.id)]),Buffer.alloc(0)));
    const signed=signCommand(v.identity,{env:"test",instance:id,operation:"prior",type:"wallet.task.read.v1",
      issued:expires-300000,expires,sequence:2,previous:Buffer.from(previous,"hex"),digest:hash("agent-wallet/peer-control/v1\0",raw)});
    const pending={intent:JSON.stringify([task.id,"task.events"]),body:raw.toString("base64"),...signed};
    v.set("head/test/"+id,{sequence:1,hash:previous,pending});
    v.set("events/CREATE1/"+id,{view:{binding_cursor:5,mpc_cursor:0}});
    return pending;
  }
  for(const id of task.aliases){
    const raw=Buffer.from(JSON.stringify({endpoint:"unix://"+socket,pin:{environment:"test",instance_id:id,
      role:role(id),device_id:id,device_version:1,device_public_key:publicKey(keys[id]).toString("base64")}}));
    v.set("registration/"+id,hash("",raw).toString("hex"));
    v.set("registration-current/"+id,raw.toString("base64"));
  }
  const committed=seed("A",Date.now()-1000);
  seed("B",Date.now()-1000);
  progress.A={head_sequence:"2",head_hash:committed.hash};
  progress.B={head_sequence:"1",head_hash:previous};
  const page=await status(v,task,true);
  assert.deepEqual(page.nodes.map(n=>n.binding_events),[[{cursor:6}],[{cursor:6}]]);
  assert.deepEqual(reads.A,[{seq:3,prev:committed.hash,action:"task.events",cursor:5}]);
  assert.deepEqual(reads.B,[{seq:2,prev:previous,action:"task.events",cursor:5}]);
  const stale=seed("B",Date.now()-1000);
  progress.B={head_sequence:"2",head_hash:"ff".repeat(32)};
  seed("A",Date.now()+60000);
  const current=await status(v,task,false);
  assert.equal(current.nodes[0].phase,"KEYGEN_RUNNING");
  assert.equal(current.nodes[1].reason,"NODE_PROGRESS_CONFLICT");
  assert.deepEqual(v.get("head/test/B").pending,stale);
  assert.equal(v.get("events/CREATE1/A").view.binding_cursor,5);
  assert.equal((await status(v,task,true)).nodes[0].binding_events[0].cursor,6);
  assert.equal(reads.A.at(-1).cursor,5);
});
