import assert from "node:assert/strict";
import crypto from "node:crypto";
import {mock} from "node:test";
import {syncBuiltinESMExports} from "node:module";
import {readFileSync,writeFileSync} from "node:fs";
import {Vault} from "../../owner/dist/state/vault.js";
import {target} from "../../owner/dist/nodes/registry.js";
import {renewTask} from "../../owner/dist/wallets/renew-task.js";
process.umask(0o077);
const f=JSON.parse(readFileSync(process.argv[2]));
const seed=crypto.createPrivateKey({format:"der",type:"pkcs8",key:Buffer.concat([Buffer.from("302e020100300506032b657004220420","hex"),Buffer.alloc(32,43)])});
mock.method(crypto,"generateKeyPairSync",()=>({privateKey:seed}));syncBuiltinESMExports();
const v=new Vault(Buffer.from("test owner password"),true);mock.restoreAll();syncBuiltinESMExports();
try{
  for(const [i,node] of f.nodes.entries()){
    const alias=i?"B":"A",raw=JSON.stringify({pin:node.pin,endpoint:node.url,ca:readFileSync(node.ca,"utf8")});
    writeFileSync(target(alias),raw);v.set("registration/"+alias,crypto.createHash("sha256").update(raw).digest("hex"));
    v.set("head/"+node.pin.environment+"/"+node.pin.instance_id,{sequence:node.sequence,hash:node.hash});
  }
  const task={...f,aliases:["A","B"],pair:{id:f.pair},binding:{wire:f.binding,expires:f.expires},boxes:["",""]};
  v.set("task/"+f.id,task);
  if(f.mode==="reauthorize"){
    // A previously acknowledged renewal must not mask a subsequent bilateral retirement.
    v.set("renew-task/"+task.id,{id:"earlier-window",type:"wallet.task.renew.v1",complete:true});
  }
  const out=await renewTask(v,task,f.mode);
  assert.equal(out.state,"CONFIRMED",JSON.stringify(out));
  assert.ok(out.nodes.every(n=>n.state==="CONFIRMED"));assert.match(out.session_id,/^[a-f0-9]{64}$/);
}finally{v.close();}
