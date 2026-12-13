import type { Vault } from "../state/vault.js";
import { credentialVersion, keyId } from "../state/vault.js";
import { readNode, token, type Pin, type Registration } from "../nodes/registry.js";
import { post } from "../nodes/transport.js";
import { acknowledge, releaseExpired, reserve, type SignedRequest } from "../nodes/sequence.js";
import { commandProgress } from "../nodes/command-progress.js";
import { lookup } from "../nodes/binding-delivery.js";
import { binary, map } from "../protocol/binding.js";
import { encode, fields, hash, signCommand } from "../protocol/wire.js";
import { device, type Pair } from "./grant.js";
import { activeTask } from "./tasks.js";
import { progress, selectSource } from "./recovery-catalog.js";

export const peerDomain="agent-wallet/peer-control/v1";
export function check(ok:unknown,code="RECOVERY_EVIDENCE_MISMATCH"):asserts ok {if(!ok)throw Error(code);}
export function operation(id:string,step:string){return hash("wallet-owner/recovery-step/v1\0",encode([id,step])).toString("hex");}
export function peerBody(n:Registration,pair:string,id:string,action:string,wallet="",version=1,payload:Buffer=Buffer.alloc(0),possession:Buffer=Buffer.alloc(0),profile=""){
  return encode(fields(peerDomain,1,action,n.pin.environment,n.pin.instance_id,pair,id,wallet,version,profile,payload,possession));
}
// JSON represents fixed-size Go byte arrays as arrays, canonical CBOR as byte strings.
export function recordCBOR(v:unknown):unknown{
  if(Array.isArray(v))return v.length>0 && v.every(x=>Number.isInteger(x)&&x>=0&&x<=255)?Buffer.from(v):v.map(recordCBOR);
  if(v && typeof v==="object" && !Buffer.isBuffer(v))return Object.fromEntries(Object.entries(v).map(([k,x])=>[k,recordCBOR(x)]));
  return v;
}
function publicDevice(pin:Pin){
  const pub=Buffer.from(pin.device_public_key,"base64");
  return {Instance:pin.instance_id,DeviceID:pin.device_id,Role:pin.role,Key:{PublicKey:[...pub],KeyID:[...keyId(pub)]},CredentialVersion:pin.device_version};
}
export type Recovery = {
 id:string;wallet:string;task:string;local:string;policy:string;oldLocal:string;
 evidence:Awaited<ReturnType<typeof selectSource>>;
 freeze:{ID:string;Environment:string;Policy:string;Wallet:string;KeyRef:string;Pair:string;BindingVersion:number;Binding:number[];Config:number[];NewLocal:ReturnType<typeof publicDevice>};
};
export function loadRecovery(v:Vault,wallet:string,id:string){
  const r=v.get<Recovery>("recovery/"+token(id));
  check(r && r.wallet===token(wallet),"UNKNOWN_WALLET_RECOVERY");return r;
}
type Response=Record<string,unknown>;
type Pending=SignedRequest & {intent:string};
function currentHead(v:Vault,n:Registration){
  return commandProgress(n,v.identity,credentialVersion(v.identity,n.pin.environment,n.pin.instance_id));
}
export async function releaseRejectedExpiry(v:Vault,n:Registration,pending:Pending,error:unknown){
  if(!(error instanceof Error) || error.message!=="NODE_REJECTED_AUTHENTICATION_EXPIRED")return false;
  const p=n.pin,scope=p.environment+"/"+p.instance_id;
  const current=await currentHead(v,n);
  const expiry=Number(map(binary(pending.proof,8192)).get(1).get(7));
  if(current.observed_at_ms===undefined || current.observed_at_ms<expiry)return false;
  releaseExpired(v,scope,pending.hash,current.head_sequence,current.head_hash,()=>{v.set("expired-recovery-command/"+scope+"/"+pending.hash,pending);});
  return true;
}
export async function chained(v:Vault,n:Registration,id:string,path:string,raw:Buffer,domain:string,type:string,
 verify:(r:Response)=>void,wallet="",method:"POST"|"GET"="POST",recovery=false,recoverResult?:(proofHash:string)=>Promise<Response>){
  const p=n.pin,scope=p.environment+"/"+p.instance_id,slot="recovery-command/"+scope+"/"+id,body=raw.toString("base64");
  const old=v.get<{body:string;result:Response}>(slot);
  if(old){check(old.body===body,"RECOVERY_OPERATION_CONFLICT");verify(old.result);return old.result;}
  const intent=JSON.stringify(["recovery",id,hash(domain+"\0",raw).toString("hex")]);
  const pending=reserve(v,scope,intent,(sequence,previous)=>{
    const issued=Date.now();
    return {body,...signCommand(v.identity,{env:p.environment,instance:p.instance_id,wallet,operation:id,type,
      digest:hash(domain+"\0",raw),sequence,previous:Buffer.from(previous,"hex"),issued,expires:issued+300000},recovery)};
  });
  let result:Response;
  try { result=await post(n,path,{body:pending.body,proof:pending.proof},method,type==="mpc.recovery.unlock.v1"?wallet:undefined); }
  catch(error){
    if(!recoverResult)throw error;
    try{result=await recoverResult(pending.hash);}
    catch{
      if(recovery && await releaseRejectedExpiry(v,n,pending,error))throw Error("RECOVERY_APPROVAL_EXPIRED_RETRY");
      throw error;
    }
  }
  verify(result);acknowledge(v,scope,pending,()=>v.set(slot,{body,result}),()=>v.get<{body:string}>(slot)?.body===body);
  return result;
}
export function savedPair(v:Vault,r:Recovery):Pair{
  const pair=v.get<Pair>("recovery-paired/"+r.id);check(pair,"RECOVERY_PAIR_REQUIRED");return pair;
}
type PairAttempt={id:string;profile:string;seconds:number;pair?:Pair;resumeConnect?:boolean};
async function startPairAttempt(v:Vault,recovery:string,nodes:Registration[],o:Record<string,string>){
  const slot="recovery-pair-attempt/"+recovery, previous=v.get<PairAttempt>(slot);
  const requested=o.operation?operation(recovery,"pair-attempt:"+token(o.operation)):undefined;
  const profile=token(o["peer-profile"]),seconds=Number(o.seconds??previous?.seconds??300);
  check(Number.isSafeInteger(seconds)&&seconds>=1&&seconds<=300,"INVALID_PAIRING_LIFETIME");
  if(previous && (!requested || requested===previous.id)){
    check(previous.profile===profile && seconds===previous.seconds,"RECOVERY_OPERATION_CONFLICT");
    return previous;
  }
  const next:PairAttempt={id:requested??recovery,profile,seconds};
  if(previous){
    check(!v.get(slot+"/retired/"+next.id),"PAIR_ATTEMPT_RETIRED");
    const connect=operation(previous.id,"connect"),draft=operation(previous.id,"draft");
    if(previous.pair){
      const expires=Number(map(binary(previous.pair.wire,8192)).get(8)),policy=await currentHead(v,nodes[1]);
      check(policy.observed_at_ms!==undefined && policy.observed_at_ms>=expires,"PAIR_AUTHORIZATION_STILL_VALID");
    }
    for(const n of nodes){
      const scope=n.pin.environment+"/"+n.pin.instance_id;
      const pending=v.get<{pending?:Pending}>("head/"+scope)?.pending;
      if(!pending)continue;
      const steps=["draft","approve-"+n.pin.role,"read-"+n.pin.role,"certificate-"+n.pin.role,"connect"];
      check(pending.intent.startsWith('["recovery",'),"NODE_COMMAND_PENDING");
      const [,oldID]=JSON.parse(pending.intent);
      check(steps.some(step=>operation(previous.id,step)===oldID),"NODE_COMMAND_PENDING");
      const evidence=await lookup(v,n,pending,oldID);
      if(evidence.phase==="COMMITTED"){
        if(oldID===draft && !previous.pair)check(evidence.original_expired===true,"PAIR_AUTHORIZATION_STILL_VALID");
        acknowledge(v,scope,pending,()=>v.set("recovery-pair-accepted/"+oldID,{hash:pending.hash,result:evidence.result}));
      }else{
        check(evidence.original_expired===true,"PAIR_COMMAND_STILL_VALID");
        releaseExpired(v,scope,pending.hash,evidence.head_sequence,evidence.head_hash,()=>v.set("expired-recovery-command/"+scope+"/"+pending.hash,pending));
      }
    }
    // An accepted connect owns the distributed handshake. A fresh Owner
    // command can only finish that same pair, even after its draft expires.
    if(previous.resumeConnect || v.get("recovery-pair-accepted/"+connect) ||
       v.get("recovery-command/"+nodes[0].pin.environment+"/"+nodes[0].pin.instance_id+"/"+connect)){
      check(previous.pair && previous.profile===profile,"RECOVERY_OPERATION_CONFLICT");
      next.pair=previous.pair;next.resumeConnect=true;
    }
  }
  v.transaction(()=>{
    check(v.get<PairAttempt>(slot)?.id===previous?.id,"CONCURRENT_RECOVERY");
    if(previous)v.set(slot+"/retired/"+previous.id,previous);
    v.set(slot,next);
  });
  return next;
}
export async function recoveryPair(v:Vault,cmd:string,wallet:string,o:Record<string,string>){
  const id=token(o.recovery);token(wallet);
  let r=v.get<Recovery>("recovery/"+id);
  if(!r){
    check(cmd==="freeze","RECOVERY_FREEZE_REQUIRED");
    const t=activeTask(v,token(o.task)),a=readNode(v,token(o["new-local"])),b=readNode(v,t.aliases[1]),old=readNode(v,t.aliases[0]);
    check(t.wallet===wallet && a.pin.role==="local" && b.pin.role==="policy" && a.pin.environment===b.pin.environment &&
      [b,old].every(n=>n.pin.instance_id!==a.pin.instance_id && n.pin.device_public_key!==a.pin.device_public_key && n.pin.recipient_id!==a.pin.recipient_id),"NEW_LOCAL_IDENTITY_REQUIRED");
    const evidence=await selectSource(v,t,o["source-file"]);
    const binding=map(binary(t.binding.wire,8192));
    const freeze={ID:id,Environment:b.pin.environment,Policy:b.pin.instance_id,Wallet:wallet,KeyRef:t.binding.keyRef,Pair:t.pair.id,
      BindingVersion:Number(binding.get(14)),Binding:[...Buffer.from(String(evidence.authority.binding_hash),"hex")],
      Config:[...Buffer.from(String(evidence.authority.config),"hex")],NewLocal:publicDevice(a.pin)};
    r={id,wallet,task:t.id,policy:t.aliases[1],oldLocal:t.aliases[0],local:o["new-local"],evidence,freeze};
    const value=r;v.transaction(()=>{check(!v.get("recovery/"+id),"CONCURRENT_RECOVERY");v.set("recovery/"+id,value);});
  }
  check(r.wallet===wallet && (!o.task || r.task===o.task) && (!o["new-local"]||r.local===o["new-local"]),"RECOVERY_OPERATION_CONFLICT");
  const a=readNode(v,r.local),b=readNode(v,r.policy);
  check(encode(recordCBOR(r.freeze.NewLocal)).equals(encode(recordCBOR(publicDevice(a.pin)))),"NEW_LOCAL_IDENTITY_CHANGED");
  const freezeDomain="agent-wallet/recovery/local/freeze/v1";
  const frozen=await chained(v,b,id,"/v1/admin/recovery/local:start",encode(fields(freezeDomain,recordCBOR(r.freeze))),freezeDomain,
    "recovery.start.v1",out=>check(out.state==="RECOVERY_LOCKED"&&out.hash===id&&out.version===r.freeze.BindingVersion),wallet,"POST",true,async proofHash=>{
      const stored=await progress(v,b,wallet,id);check(stored.freeze_proof_hash===proofHash && encode(recordCBOR(stored.freeze)).equals(encode(recordCBOR(r.freeze))));
      return {state:"RECOVERY_LOCKED",hash:id,version:r.freeze.BindingVersion};
    });
  if(cmd==="freeze")return frozen;
  const completed=v.get<Pair>("recovery-paired/"+id);
  if(completed){
    const last=v.get<PairAttempt>("recovery-pair-attempt/"+id);
    check(!last || last.profile===token(o["peer-profile"]),"RECOVERY_OPERATION_CONFLICT");
    return {recovery_id:id,pair_id:completed.id,state:"PAIRED"};
  }
  const attempt=await startPairAttempt(v,id,[a,b],o);
  let pair=attempt.pair;
  if(!attempt.resumeConnect){
    const draft=operation(attempt.id,"draft"),draftDomain="agent-wallet/pairing-draft/v1",authDomain="agent-wallet/pairing-authorization/v1";
    const d=await chained(v,b,draft,"/v1/admin/pairings:prepare",encode(fields(draftDomain,1,b.pin.environment,b.pin.instance_id,draft,device(a.pin),device(b.pin),attempt.seconds)),draftDomain,
      "instance.pair.prepare.v1",out=>check(typeof out.pairing_id==="string" && /^[0-9a-f]{64}$/.test(out.pairing_id)));
    const wire=binary(d.authorization,8192),body=map(wire),prepared={id:String(d.pairing_id),wire:wire.toString("base64")};
    check(body.get(1)===authDomain && body.get(3)===a.pin.environment && body.get(4)===prepared.id &&
      encode(body.get(5)).equals(encode(device(a.pin))) && encode(body.get(6)).equals(encode(device(b.pin))) &&
      "0x"+hash(authDomain+"\0",wire).toString("hex")===d.authorization_hash,"PAIR_DRAFT_MISMATCH");
    v.transaction(()=>{
      const slot="recovery-pair-attempt/"+id;
      check(v.get<PairAttempt>(slot)?.id===attempt.id,"CONCURRENT_RECOVERY");
      v.set(slot,{...attempt,pair:prepared});
    });
    for(const n of [b,a]){
      const side=n.pin.role,approve=operation(attempt.id,"approve-"+side),cert=operation(attempt.id,"certificate-"+side);
      await chained(v,n,approve,"/v1/admin/instances:pair",wire,authDomain,"instance.pair.v1",out=>{
        const view=out.pairing as Response;check(view?.pairing_id===prepared.id&&view.owner_authorized===true&&view.authorization===prepared.wire);
      });
      const lookup=operation(attempt.id,"read-"+side),readDomain="agent-wallet/pairing-read/v1";
      await chained(v,n,lookup,"/v1/admin/pairings/"+prepared.id,encode(fields(readDomain,1,n.pin.environment,n.pin.instance_id,prepared.id,lookup)),readDomain,
        "instance.pair.read.v1",out=>check(out.pairing_id===prepared.id&&out.authorization===prepared.wire&&out.owner_authorized===true),"","GET");
      await chained(v,n,cert,"/v1/admin/peer-control",peerBody(n,prepared.id,cert,"certificate.issue"),peerDomain,
        "instance.peer.certificate.v1",out=>check(out.state==="CERTIFICATE_READY"&&out.version===1));
    }
    pair=prepared;
  }
  check(pair,"RECOVERY_PAIR_REQUIRED");
  const connect=operation(attempt.id,"connect");
  const paired=await chained(v,a,connect,"/v1/admin/peer-control",peerBody(a,pair.id,connect,"pair.connect","",0,Buffer.alloc(0),Buffer.alloc(0),attempt.profile),
    peerDomain,"instance.peer.connect.v1",out=>check(out.state==="PAIRED" && out.version===1));
  v.transaction(()=>{v.set("recovery-paired/"+id,pair);v.set("pair/"+[a.pin.environment,a.pin.instance_id,b.pin.instance_id].join("/"),pair);});
  return {recovery_id:id,pair_id:pair.id,state:paired.state};
}
