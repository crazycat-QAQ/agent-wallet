import {createPublicKey,randomBytes,verify} from "node:crypto";
import {type Vault,keyId} from "../state/vault.js";
import {readNode,type Pin} from "../nodes/registry.js";
import {post} from "../nodes/transport.js";
import {map,binary} from "../protocol/binding.js";
import {fields,encode,hash,zero,signCommand} from "../protocol/wire.js";
import {status} from "./status.js";
import {submit,type Task} from "./tasks.js";

type Proposal={nomination:string;local_receipt:string;policy_receipt:string};
type View={effective_grant_hash:string;effective_until:number;session_id?:string;phase:string;next_action:string;
  latest?:{session_id:string;descriptor_hash:string;proposal_hash:string;successor_id:string;start_allocated?:boolean};retry_proposal?:Proposal};
type Packet={id:string;body:string;proof:string;type:string;source:string;expected:string;expires:number;complete?:boolean};
function requireFact(v:unknown):asserts v {if(!v)throw Error("TASK_RENEWAL_EVIDENCE_CONFLICT");}
function retirement(proposal:Proposal,pins:Pin[],task:Task,view:View){
  const nomination=binary(proposal.nomination,256),latest=view.latest;
  requireFact(latest && nomination.length===96+Buffer.byteLength(task.id) && nomination.subarray(96).toString()===task.id &&
    nomination.subarray(0,32).toString("hex")===latest.session_id && nomination.subarray(32,64).toString("hex")===latest.successor_id &&
    nomination.subarray(64,96).toString("hex")===latest.descriptor_hash);
  const digest=hash("agent-wallet/keygen-retirement/v1\0",nomination);
  requireFact(latest.proposal_hash===digest.toString("hex"));
  for(const [i,raw] of [proposal.local_receipt,proposal.policy_receipt].entries()){
    const signed=map(binary(raw,8192)),m=signed.get(1),header=m.get(1),pub=Buffer.from(pins[i].device_public_key,"base64");
    const expected=fields(1,"agent-wallet/device-envelope/v1",pins[i].environment,fields("wallet",pins[1-i].instance_id,task.wallet),"ed25519",
      keyId(pub),pins[i].device_version,"mpc.keygen.retired-no-result.v1",digest);
    const key=createPublicKey({format:"der",type:"spki",key:Buffer.concat([Buffer.from("302a300506032b6570032100","hex"),pub])});
    requireFact(encode(header).equals(encode(expected)) && m.get(2)===pins[i].instance_id && m.get(3)===pins[i].device_id && m.get(4)===pins[i].role &&
      m.get(5).get(2)===latest.session_id && verify(null,hash("agent-wallet/device-envelope/v1",encode(m)),key,signed.get(2)));
  }
  return nomination;
}
export async function renewTask(v:Vault,t:Task,cmd:string){
  const current=await status(v,t,false),nodes=t.aliases.map(a=>readNode(v,a)),pins=nodes.map(n=>n.pin);
  if(current.state!=="PENDING")return current;
  const slot="renew-task/"+t.id,previous=v.get<Packet>(slot);
  let packet=previous;
  const views:View[]=[];
  for(const n of current.nodes){
    if(n.phase==="UNCONFIRMED"){
      if(n.reason!=="NODE_REJECTED_NOT_FOUND" && !previous)return current;
      continue;
    }
    const view=v.get<{view:View}>("view/"+t.id+"/"+n.alias)?.view;if(view)views.push(view);
  }
  const retry=cmd==="reauthorize",type=retry?"wallet.task.retry.v1":"wallet.task.renew.v1";
  if(previous && !previous.complete && previous.type!==type)throw Error("PENDING_TASK_AUTHORIZATION");
  if(previous?.complete){
    const freshRetirement=retry && views.length===2 && views.every(view=>view.next_action==="OWNER_REAUTH_REQUIRED" && view.latest?.successor_id!==previous.id);
    if(!freshRetirement && (!views.length || views.every(view=>view.effective_until>Date.now())))return current;
  }
  if(!previous||previous.complete){
    if(!views.length)return current;
    const first=views[0],issued=Date.now(),expires=Math.min(issued+300000,t.binding.expires);
    if(expires<=issued)throw Error("WALLET_BINDING_EXPIRED");
    if(!retry && views.some(view=>view.latest?.start_allocated||view.retry_proposal))return {...current,next_action:"inspect_original_session"};
    if(!retry && views.some(view=>view.effective_until>issued))return submit(v,t);
    let id:string,payload:Buffer,extra=Buffer.alloc(0) as Buffer;
    const source=first.effective_grant_hash;requireFact(/^[a-f0-9]{64}$/.test(source));
    if(retry){
      requireFact(views.length===2 && views.every(view=>view.next_action==="OWNER_REAUTH_REQUIRED" && view.retry_proposal));
      const a=retirement(first.retry_proposal!,pins,t,first),b=retirement(views[1].retry_proposal!,pins,t,views[1]);requireFact(a.equals(b));
      id=a.subarray(32,64).toString("hex");const times=Buffer.alloc(16);times.writeBigUInt64BE(BigInt(issued));times.writeBigUInt64BE(BigInt(expires),8);
      payload=Buffer.concat([a.subarray(0,96),times,a.subarray(96)]);
    }else{
      requireFact(views.every(view=>view.effective_grant_hash===source && view.next_action==="AUTHORIZATION_EXPIRED"));
      const sessions=new Set(views.map(view=>view.session_id).filter(Boolean));requireFact(sessions.size<=1);
      const old=[...sessions][0];id=randomBytes(32).toString("hex");payload=Buffer.concat([Buffer.from(source,"hex"),old?Buffer.from(old,"hex"):zero,Buffer.from(t.id)]);
      const original=binary(t.body,65536),size=Buffer.alloc(4);size.writeUInt32BE(original.length);
      extra=Buffer.concat([size,original,binary(t.proof,8192)]);
    }
    const a=pins[0],body=encode(fields("agent-wallet/peer-control/v1",1,retry?"keygen.reauthorize":"task.renew",a.environment,a.instance_id,t.pair.id,id,t.wallet,map(binary(t.binding.wire,8192)).get(14),"",payload,extra));
    const signed=signCommand(v.identity,{env:a.environment,instance:a.instance_id,operation:id,type,digest:hash("agent-wallet/peer-control/v1\0",body),issued,expires,sequence:1,previous:zero});
    const proposed={id,source,type,body:body.toString("base64"),proof:signed.proof,expires,expected:retry?hash("agent-wallet/keygen-reauthorize/v1\0",payload).toString("hex"):signed.hash};
    packet=v.transaction(()=>{v.assertCurrentSigner();if(v.get("rotation/active"))throw Error("OWNER_ROTATION_PENDING");const existing=v.get<Packet>(slot);if(existing?.id!==previous?.id)throw Error("CONCURRENT_TASK_RENEWAL");v.set(slot,proposed);return proposed;});
  }
  if(!packet)throw Error("MISSING_TASK_AUTHORIZATION");
  const q=packet;
  const results=await Promise.all(nodes.map(async(n,i)=>{
    const key=slot+"/"+q.id+"/"+t.aliases[i];
    try{
      if(!v.get(key)){
        const out=await post(n,"/v1/admin/peer-control",{body:q.body,proof:q.proof});
        requireFact(out.state===(retry?"KEYGEN_REAUTH_RECORDED":"AUTHORIZATION_RENEWED") && out.hash===q.expected && Number.isSafeInteger(out.version));
        v.set(key,out);
      }
      if(!retry && t.boxes[i]){
        const result=await post(n,"/v1/admin/tasks:submit",{body:t.body,proof:t.proof,sealed_input:t.boxes[i]},"POST",t.wallet);
        requireFact(result.task_id===t.id);
      }
      return {alias:t.aliases[i],state:"CONFIRMED"};
    }catch(e){return {alias:t.aliases[i],state:"UNCONFIRMED",reason:e instanceof Error?e.message:"TRANSPORT_ERROR"};}
  }));
  const complete=results.every(n=>n.state==="CONFIRMED");
  if(complete)v.transaction(()=>{if(v.get<Packet>(slot)?.id===q.id)v.set(slot,{...q,complete:true});});
  return {task_id:t.id,session_id:q.id,state:complete?"CONFIRMED":"PENDING",nodes:results};
}
