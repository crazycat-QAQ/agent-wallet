import { readNode, token } from "../nodes/registry.js";
import { lookup } from "../nodes/binding-delivery.js";
import { releaseExpired, type SignedRequest } from "../nodes/sequence.js";
import { binary, checkProof, inspect, type Binding } from "../protocol/binding.js";
import { encode, hash } from "../protocol/wire.js";
import type { Vault } from "../state/vault.js";
import { bindingCommand } from "./binding.js";
import { verifyRecord } from "./receipts.js";
import { progress, hexBytes } from "./recovery-catalog.js";
import { chained, check, loadRecovery, operation, peerBody, peerDomain } from "./recovery-pair.js";
import { recoveryRisks } from "./recovery-cancel.js";
import { currentConfig, replacement } from "./recovery-replace.js";
import { head } from "./renew-policy.js";

type Enrollment = {application:string;manifest:string;proof:string;ready:string;bID:string};
export async function recoveryBinding(v:Vault,cmd:string,wallet:string,o:Record<string,string>){
  const r=loadRecovery(v,wallet,o.recovery), g=replacement(v,r), config=currentConfig(v,r);
  const app=token(o.operation), a=readNode(v,r.local), b=readNode(v,r.policy);
  const scope={id:r.id,source:readNode(v,r.oldLocal).pin.instance_id,target:a.pin.instance_id,keyRef:r.freeze.KeyRef};
  if(cmd==="draft")return bindingCommand(v,"draft",app,{wallet,local:r.local,manifest:o.manifest},undefined,scope);
  const binding=()=>{const draft=v.get<Binding>("binding/"+app);
    check(draft && draft.wallet===wallet && draft.local===r.local && draft.recovery?.id===r.id,"RECOVERY_DRAFT_REQUIRED"); return draft;};
  const original=binding(), parsed=inspect(v,original,a);
  const base={Recovery:r.id,Config:[...Buffer.from(config,"hex")],Manifest:parsed.signManifest().toString("base64"),
    Recipient:{Version:a.pin.recipient_version,KeyID:[...Buffer.from(a.pin.recipient_id,"hex")]}};
  const slot="recovery-enrollment/"+r.id;
  const runStep=async(side:0|1,ready:boolean,id:string,proof:string,remote?:string,historical?:string)=>{
    const n=side?b:a, other=side?a:b, state=ready?"RECOVERY_READY":"RECOVERY_COMPLETED";
    const action=ready?"mpc.recovery.complete.ready":"mpc.recovery.complete";
    const raw=peerBody(n,g.pair,id,action,wallet,g.version,Buffer.from(JSON.stringify({...base,Possession:proof,Peer:remote,PolicyEvidence:historical})));
    const digest=hash(peerDomain+"\0",raw);
    const out=await chained(v,n,id,"/v1/admin/peer-control",raw,peerDomain,action+".v1",response=>{
      check(response.state===state);
      const record=verifyRecord(response.payload,n.pin,other.pin,{id:r.id,wallet,pair:{id:g.pair}},action,id,digest,
        {kind:ready?"RECOVERY_DEVICE_READY":"RECOVERY_DEVICE_COMPLETED",state,id:ready?id:r.id,version:1});
      const evidence=v.get<{Statements:{Package:number[]}[]}>("replacement-evidence/"+g.id+"/"+(side?r.policy:r.local));
      const ev=record.payload;
      check(evidence && ev.ReservationVersion===1 && hexBytes(ev.Package,32)===hexBytes(evidence.Statements[side].Package,32));
      check(ev.Recovery===r.id && hexBytes(ev.Config,32)===config && hexBytes(ev.Manifest,32)===parsed.digest.toString("hex") &&
        hexBytes(ev.Binding,32)===hash("agent-wallet/wallet-peer-binding/v1\0",binary(g.wireBinding,8192)).toString("hex") &&
        ev.Version===Number(parsed.manifest.get(7)) && ev.Recipient.Version===a.pin.recipient_version && hexBytes(ev.Recipient.KeyID,32)===a.pin.recipient_id);
    },wallet,"POST",false,async()=>({state,payload:(await progress(v,n,wallet,r.id,id)).receipt}));
    return String(out.payload);
  };
  // A new proof can replace an unaccepted command only after the old packet
  // expired and a signed current-controller query confirms its slot is free.
  const retired=async(node:typeof a,id:string)=>{
    const scope=node.pin.environment+"/"+node.pin.instance_id;
    const pending=v.get<{pending?:SignedRequest & {intent:string}}>("head/"+scope)?.pending;
    if(!pending)return false;
    if(!pending.intent.startsWith('["recovery",') || JSON.parse(pending.intent)[1]!==id)return false;
    const evidence=await lookup(v,node,pending,id);
    if(evidence.phase!=="UNOBSERVED" || evidence.original_expired!==true)return false;
    releaseExpired(v,scope,pending.hash,evidence.head_sequence,evidence.head_hash,()=>{});
    return true;
  };
  let candidate=v.get<Enrollment>(slot+"/candidate");
  let authority=v.get<string>(slot+"/authority");
  // Resume Policy's original request first when the reply may have been lost.
  if(candidate && !authority){
    check(candidate.manifest===original.manifest,"RECOVERY_MANIFEST_CHANGED");
    try { authority=await runStep(1,false,candidate.bID,candidate.proof,candidate.ready);v.set(slot+"/authority",authority); }
    catch(e){ if(!await retired(b,candidate.bID))throw e;
      v.set(slot+"/candidate",null);candidate=undefined; }
  }
  if(!authority || !candidate){
    const risks=await recoveryRisks(v,b,r);
    check(!risks.groups.some(g=>g.at_risk),"UNSETTLED_RECOVERY_RISK");
    const proofState=await bindingCommand(v,"read",app,{});
    check(proofState.state==="PROVED","AGENT_PROOF_REQUIRED");
    const proof=binding().proof!;checkProof(parsed,binary(proof,8192),Date.now());
    const attempt=operation(r.id,app+":"+hash("",binary(proof,8192)).toString("hex"));
    const ready=await runStep(0,true,operation(attempt,"ready"),proof);
    candidate={application:app,manifest:original.manifest,proof,ready,bID:operation(attempt,"policy")};
    const entry=candidate;v.transaction(()=>{check(!v.get(slot+"/candidate"),"CONCURRENT_RECOVERY");v.set(slot+"/candidate",entry);});
    authority=await runStep(1,false,candidate.bID,proof,ready);v.set(slot+"/authority",authority);
  }
  check(candidate.manifest===original.manifest,"RECOVERY_MANIFEST_CHANGED");
  if(!v.get(slot+"/local")){
    let proof=candidate.proof, historical:string|undefined;
    const pending=v.get<{id:string;proof:string;historical?:string}>(slot+"/mirror");
    let mirror=pending;
    if(pending){
      try{const local=await runStep(0,false,pending.id,pending.proof,authority,pending.historical);v.set(slot+"/mirror-result",local);}
      catch(e){if(!await retired(a,pending.id))throw e;mirror=undefined;}
    }
    if(!mirror){
    if(Date.now()>=Number(parsed.manifest.get(14))){
      const receipt=await progress(v,b,wallet,r.id,candidate.bID);
      check(receipt.receipt===authority && typeof receipt.policy_evidence==="string","POLICY_ENROLLMENT_EVIDENCE_REQUIRED");historical=receipt.policy_evidence;
    }else{
      try{checkProof(parsed,binary(proof,8192),Date.now());}
      catch{await bindingCommand(v,"read",app,{});proof=binding().proof!;checkProof(parsed,binary(proof,8192),Date.now());}
    }
    const id=operation(r.id,"local:"+hash("",encode([proof,historical??""])).toString("hex"));
    v.set(slot+"/mirror",{id,proof,historical});
    v.set(slot+"/mirror-result",await runStep(0,false,id,proof,authority,historical));
    }
    v.transaction(()=>{v.set(slot+"/local",v.get(slot+"/mirror-result"));
      for(const n of [a,b])v.set("recovered-wallet/"+n.pin.environment+"/"+n.pin.instance_id+"/"+wallet,
        {source:r.oldLocal,keyRef:r.freeze.KeyRef,task:r.task,aliases:[r.local,r.policy],wire:g.wireBinding,pair:g.pair,config,session:g.id});});
  }
  const current=await head(v,r.policy,wallet,r.oldLocal);
  const local=await head(v,r.local,wallet,r.oldLocal).catch((err:Error)=>{
    if(!["NODE_REJECTED_NOT_FOUND","NODE_REJECTED_POLICY_NOT_FOUND","NODE_REJECTED_INVALID_STATE_TRANSITION","NODE_REJECTED_POLICY_SYNC_REQUIRED"].includes(err.message))throw err;
    return undefined;
  });
  const now=Date.now(), valid=now>=Number(current.manifest.get(13)) && now<Number(current.manifest.get(14));
  return {wallet,recovery_id:r.id,application_id:app,config,policy_version:String(current.manifest.get(7)),manifest_hash:current.digest,
    state:!valid?"POLICY_RENEWAL_REQUIRED":local?.digest===current.digest?"RECOVERY_COMPLETED":"AWAITING_LOCAL_SYNC"};
}
