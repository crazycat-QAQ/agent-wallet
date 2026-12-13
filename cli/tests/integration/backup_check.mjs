import assert from "node:assert/strict";
import {randomUUID} from "node:crypto";
import {managementRequest,operationLookup,operationReceipt} from "../../owner/dist/protocol/remote-management.js";
import {encode,hash,zero} from "../../owner/dist/protocol/wire.js";
import {map} from "../../owner/dist/protocol/binding.js";
import {readNode} from "../../owner/dist/nodes/registry.js";
import {post} from "../../owner/dist/nodes/transport.js";
export async function backupCheck(v,alias,wallet,version,pkg,config,recovery){
  const n=readNode(v,alias),pin=n.pin,scope="head/"+pin.environment+"/"+pin.instance_id;
  const head=v.get(scope),issued=Date.now(),clock={issued,expires:issued+60000};
  const q={wallet,version,packageHash:Buffer.from(pkg,"hex"),operation:randomUUID(),...(config?{config:Buffer.from(config,"hex")}:{})};
  const write={...q,action:config?"mpc.verify-stored":"wallet.verify-stored"};
  const packet=await managementRequest(v.identity,pin,write,{recovery},{...clock,sequence:head.sequence+1,previous:Buffer.from(head.hash,"hex")});
  const base="/v1/admin/wallets/"+wallet+":",raw=Buffer.from(packet.body,"base64"),path=base+(config?"mpc-verify-backup":"verify-stored-backup");
  const send=async(path,body)=>{try{return await post(n,path,body)}catch(e){throw Error(path+" "+e.message)}};
  const receipt=operationReceipt(await send(path,packet),pin,write,raw);
  assert.equal(receipt.result.state,"VERIFIED",JSON.stringify(receipt));
  const query=randomUUID(),lookup=operationLookup(v.identity,pin,write,raw,query,clock);
  const second=operationReceipt(await send("/v1/admin/operations:read",lookup),pin,write,raw,query);
  assert.deepEqual(second.result,receipt.result);
  v.set(scope,{sequence:head.sequence+1,hash:hash("agent-wallet/owner-command/v1",encode(map(Buffer.from(packet.proof,"base64")).get(1))).toString("hex")});
  const read={...q,action:config?"mpc.backup-health":"wallet.backup-health",operation:randomUUID()};
  const health=await managementRequest(v.identity,pin,read,{},{...clock,sequence:1,previous:zero});
  const checked=await send(base+(config?"mpc-backup-health":"backup-health"),health);
  assert.equal(checked.package_hash,pkg);assert.equal(checked.health.state,"HEALTHY",JSON.stringify(checked));
}
