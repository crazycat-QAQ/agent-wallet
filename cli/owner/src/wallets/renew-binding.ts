import {type Vault} from "../state/vault.js";
import {randomUUID} from "node:crypto";
import {post} from "../nodes/transport.js";
import {token,readNode} from "../nodes/registry.js";
import {deliver} from "../nodes/binding-delivery.js";
import {map,binary} from "../protocol/binding.js";
import {fields,encode,hash,signCommand,zero} from "../protocol/wire.js";
import {verifyRecord,ownerProofHash} from "./receipts.js";
import {activeTask,activeConfig as currentConfig,bindingRenewalWriter} from "./tasks.js";

type Intent = {wire:string; config:string; previous:string; expires:number; task:string; wallet:string; complete?:boolean};
const bindingDomain="agent-wallet/wallet-peer-binding/v1\0";
export async function renewBinding(v:Vault,wallet:string,o:Record<string,string>){
  const t=activeTask(v,token(o.task)), operation=token(o.operation), expires=Number(o["expires-at"]);
  token(operation+"-prepare");token(operation+"-commit");
  if(t.wallet!==token(wallet)||!Number.isSafeInteger(expires)||expires<=0||expires>253402300799999)throw Error("INVALID_BINDING_RENEWAL");
  const slot="binding-renewal/"+operation,lock="binding-renewing/"+t.id,nodes=t.aliases.map(alias=>readNode(v,alias));
  let intent=v.get<Intent>(slot);
  const activeConfig=()=>currentConfig(v,activeTask(v,t.id))?.config ?? v.get<{config:string}>("complete/"+t.id)?.config;
  function checkWriter(){
    const writer=bindingRenewalWriter(v,t.id);
    if(writer && writer!==operation)throw Error("BINDING_RENEWAL_PENDING");
    if(!writer && v.get("refresh-current/"+t.id))throw Error("REFRESH_PENDING");
  }
  if(!intent){
    const original=binary(t.binding.wire,8192), next=map(original), previous=hash(bindingDomain,original);
    const config=activeConfig();
    if(!config || !/^[0-9a-f]{64}$/.test(config)|| expires<=next.get(17)||expires<=Date.now())throw Error("ACTIVE_CONFIG_AND_EXTENSION_REQUIRED");
    next.set(14, next.get(14)+1);next.set(15,previous);next.set(17,expires);
    intent={wire:encode(next).toString("base64"),previous:previous.toString("hex"),config,expires,task:t.id,wallet};
    v.transaction(()=>{checkWriter();if(v.get(slot))throw Error("BINDING_RENEWAL_PENDING");v.set(slot,intent);});
  }
  if(intent.task!==t.id||intent.wallet!==wallet||intent.expires!==expires)throw Error("BINDING_RENEWAL_CONFLICT");
  const grant=intent, wire=binary(grant.wire,8192), version=map(wire).get(14), digest=hash(bindingDomain,wire).toString("hex");
  const summary={wallet_id:wallet,operation,config:grant.config,version,expires_at:expires,binding_hash:digest};
  const finalState=()=>Date.now()>=expires ? "COMMITTED_EXPIRED" : "COMPLETE";
  if(grant.complete)return {...summary,state:finalState()};
  checkWriter();
  const proposal=Buffer.concat([Buffer.from(grant.config,"hex"),wire]);
  if(!v.get(slot+"/checked")){
    const checks=await Promise.allSettled(nodes.map(async n=>{
      const action="wallet.binding.renew.inspect", id=randomUUID(), now=Date.now(), pin=n.pin;
      const raw=encode(fields("agent-wallet/peer-control/v1",1,action,pin.environment,pin.instance_id,t.pair.id,id,wallet,version,"",proposal,Buffer.alloc(0)));
      const {proof}=signCommand(v.identity,{env:pin.environment,instance:pin.instance_id,operation:id,type:"instance.peer."+action+".v1",digest:hash("agent-wallet/peer-control/v1\0",raw),sequence:1,previous:zero,issued:now,expires:now+60000});
      const reply=await post(n,"/v1/admin/peer-control",{body:raw.toString("base64"),proof});
      if(reply.state!=="RENEWABLE"||reply.version!==version||reply.hash!==digest)throw Error("BINDING_PREFLIGHT_MISMATCH");
    }));
    if(checks.some(x=>x.status==="rejected"))return {...summary,state:"INSPECTION_PENDING",nodes:checks.map((r,i)=>({node:t.aliases[i],state:r.status==="fulfilled"?"READY":"UNCONFIRMED",...(r.status==="rejected"?{reason:String(r.reason?.message??r.reason)}:{})}))};
    const alreadyComplete=v.transaction(()=>{
      if(v.get<Intent>(slot)?.complete)return true;
      checkWriter();
      const current=activeTask(v,t.id);
      if(activeConfig()!==grant.config || !hash(bindingDomain,binary(current.binding.wire,8192)).equals(Buffer.from(grant.previous,"hex")))
        throw Error("BINDING_RENEWAL_CONFLICT");
      // A legacy lock without /checked predates every possible prepare delivery.
      v.set(lock,operation);v.set(slot+"/checked",true);
      return false;
    });
    if(alreadyComplete)return {...summary,state:finalState()};
  }
  async function step(i:number,phase:"prepare"|"commit",payload:Buffer){
    const action="wallet.binding.renew."+phase, op=token(operation+"-"+phase), pin=nodes[i].pin;
    const raw=encode(fields("agent-wallet/peer-control/v1",1,action,pin.environment,pin.instance_id,t.pair.id,op,wallet,version,"",payload,Buffer.alloc(0)));
    const reply=await deliver(v,{node:t.aliases[i],operation:op,type:"instance.peer."+action+".v1",path:"/v1/admin/peer-control",body:raw,digest:hash("agent-wallet/peer-control/v1\0",raw)});
    const sent=v.get<{proof:string}>("binding-command/"+pin.environment+"/"+pin.instance_id+"/"+op);
    if(!sent || reply.hash!==digest || reply.version!==version)throw Error("BINDING_RECEIPT_MISMATCH");
    const proof=verifyRecord(reply.receipt,pin,nodes[1-i].pin,t,action,op,ownerProofHash(sent.proof));
    if(proof.payload.Renewal?.Operation!==operation+"-prepare"||Buffer.from(proof.payload.Renewal.Config).toString("hex")!==grant.config ||
      proof.payload.Binding.Version!==version|| proof.payload.Binding.ExpiresAt!==expires ||Buffer.from(proof.payload.Binding.PreviousHash).toString("hex")!==grant.previous)throw Error("BINDING_RECEIPT_MISMATCH");
    return binary(reply.receipt,110000);
  }
  const prepared=await Promise.allSettled(nodes.map((_,i)=>step(i,"prepare",proposal)));
  function progress(results:PromiseSettledResult<Buffer>[]){return results.map((r,i)=>r.status==="fulfilled"?{node:t.aliases[i],state:"CONFIRMED"}:{node:t.aliases[i],state:"UNCONFIRMED",reason:String(r.reason?.message??r.reason)});}
  if(prepared.some(x=>x.status==="rejected"))return {...summary,state:"PREPARE_PENDING",nodes:progress(prepared)};
  const receipts=prepared.map(x=>(x as PromiseFulfilledResult<Buffer>).value);
  const commits=await Promise.allSettled(nodes.map((_,i)=>step(i,"commit",receipts[1-i])));
  if(commits.some(x=>x.status==="rejected"))return {...summary,state:"COMMIT_PENDING",nodes:progress(commits)};
  v.transaction(()=>{if(v.get(slot) && !v.get<Intent>(slot)?.complete){
    if(v.get(lock)!==operation)throw Error("BINDING_RENEWAL_CONFLICT");
    v.set("active-binding/"+t.id,{...t.binding,wire:grant.wire,expires,pair:t.pair.id});v.set(slot,{...grant,complete:true});v.remove(lock);
  }});
  return {...summary,state:finalState(),nodes:progress(commits)};
}
