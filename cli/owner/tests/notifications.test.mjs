import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import {generateKeyPairSync,sign} from "node:crypto";
import {mkdtempSync,writeFileSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {Vault,keyId,publicKey} from "../dist/state/vault.js";
import {target} from "../dist/nodes/registry.js";
import {encode,fields,hash,zero} from "../dist/protocol/wire.js";
import {map} from "../dist/protocol/binding.js";
import {notifications} from "../dist/wallets/notifications.js";

test("wallet notifications recover after interruption, validate the source and deduplicate the mirror",async()=>{
  const root=mkdtempSync(join(tmpdir(),"owner-events-"));process.env.XDG_CONFIG_HOME=root;process.env.XDG_DATA_HOME=root;process.umask(0o077);
  const v=new Vault(Buffer.from("test password"),true),servers=[];
  const keys=["A","B"].map(()=>generateKeyPairSync("ed25519").privateKey);
  const pk=publicKey(keys[0]),domain="agent-wallet/audit-event/v1";
  const body=encode(fields(domain,1,"test","A","W1","local","R9",1,zero,zero,"SIGN_GATE","R9",1,Buffer.alloc(32,1),keyId(pk),1,"2026-11-29T00:00:00.000000000Z"));
  const signed=encode(fields(body,sign(null,hash(domain+"\0",body),keys[0]))).toString("base64");
  let corrupt=false,offline=false;
  try{
    for(const [i,alias] of ["A","B"].entries()){
      const socket=join(root,alias+".sock"),pin={environment:"test",instance_id:alias,role:i?"policy":"local",device_id:alias};
      const raw=JSON.stringify({pin,endpoint:"unix:"+socket,fingerprint:alias});
      writeFileSync(target(alias),raw);v.set("registration/"+alias,hash("",Buffer.from(raw)).toString("hex"));
      const srv=http.createServer(async(req,res)=>{
        if(i && offline){req.socket.destroy();return;}
        const chunks=[];for await(const x of req)chunks.push(x);
        const msg=JSON.parse(Buffer.concat(chunks)),q=map(Buffer.from(msg.body,"base64")),prev=q.get(11).toString(),next="1."+"a".repeat(64);
        const item={encoded:signed,audit_key:(corrupt?publicKey(keys[1]):pk).toString("base64"),destination:i?"peer-audit":"local-events"};
        res.end(JSON.stringify({state:"DELIVERED_PAGE",hash:q.get(7),version:1,payload:Buffer.from(JSON.stringify({previous:prev,next,items:prev?[]:[item],source_audit_key:publicKey(keys[i]).toString("hex")})).toString("base64")}));
      });
      servers.push(srv);await new Promise(resolve=>srv.listen(socket,resolve));
    }
    const bind=fields(...Array(13).fill(0),1);
    v.set("task/C",{id:"C",wallet:"W1",aliases:["A","B"],pair:{id:"pair"},binding:{wire:encode(bind).toString("base64")}});
    const get=()=>notifications(v,"W1",{task:"C"});
    offline=true;corrupt=true;assert.equal((await get()).nodes[0].state,"UNCONFIRMED");corrupt=false;
    const write=v.set.bind(v);v.set=(k,x)=>{if(k==="notifications/test/W1/pair/A")throw Error("INTERRUPTED");write(k,x);};
    assert.equal((await get()).nodes[0].reason,"INTERRUPTED");v.set=write;
    const first=await get();assert.equal(first.nodes[0].events[0].event_id,"R9");assert.equal(first.nodes[1].state,"UNCONFIRMED");
    offline=false;const second=await get();assert.ok(second.nodes.every(n=>n.events.length===0));
    assert.equal((await notifications(v,"W1",{task:"C",node:"A",event:"R9"})).encoded,signed);
  }finally{v.close();await Promise.all(servers.map(s=>new Promise(resolve=>s.close(resolve))));}
});
