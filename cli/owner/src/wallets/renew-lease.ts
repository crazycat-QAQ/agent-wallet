import {randomUUID} from "node:crypto";
import type {Vault} from "../state/vault.js";
import {readNode,token} from "../nodes/registry.js";
import {post} from "../nodes/transport.js";
import {encode,fields,hash,signCommand,zero} from "../protocol/wire.js";
import {localHD} from "./local-hd.js";
import {unlockMPC} from "./mpc-unlock.js";
export async function renewLease(v:Vault,wallet:string,o:Record<string,string>){
  const alias=token(o.node),id=token(o.operation),n=readNode(v,alias),p=n.pin;
  if(!o["wallet-version"])return unlockMPC(v,wallet,o);
  if(p.role!=="local"||o.task)throw Error("LEASE_SCOPE_MISMATCH");
  const result=await localHD(v,"unlock",id,{...o,local:alias,wallet});
  if(result.phase!=="COMPLETED")return result;
  const query=randomUUID(),issued=Date.now(),type="wallet.lease-receipt";
  const raw=encode(fields("agent-wallet/local-management-body/v1",1,type,p.environment,p.instance_id,wallet,query,id,"",0,0,"",Buffer.alloc(33),zero,zero,zero,""));
  const {proof}=signCommand(v.identity,{env:p.environment,instance:p.instance_id,wallet,operation:query,type:type+".v1",digest:hash("agent-wallet/local-management-body/v1\0",raw),sequence:1,previous:zero,issued,expires:issued+60000});
  const r=await post(n,"/v1/admin/wallets/"+wallet+":lease-receipt",{body:raw.toString("base64"),proof});
  if(r.operation_id!==id||r.query_id!==query||r.instance_id!==p.instance_id||r.wallet_id!==wallet||r.environment!==p.environment||r.role!==p.role||!Number.isSafeInteger(r.expires_at))throw Error("LEASE_RECEIPT_MISMATCH");
  return {operation_id:id,wallet_id:wallet,instance_id:p.instance_id,state:"LEASE_ISSUED",expires_at:r.expires_at};
}
