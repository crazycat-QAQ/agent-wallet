import { captureBackup } from "./recovery-catalog.js";
import { createPublicKey, randomBytes, randomUUID, verify } from "node:crypto";
import { keyId, type Vault } from "../state/vault.js";
import { token, readNode, type Registration } from "../nodes/registry.js";
import { post } from "../nodes/transport.js";
import { binary, map } from "../protocol/binding.js";
import { encode, fields, hash, signCommand, zero } from "../protocol/wire.js";
import { sealNodeInput } from "../protocol/node-input.js";
import { activeConfig, activeTask, bindingRenewalWriter, readRecoveryKeyFile, recoveryKey, type Task } from "./tasks.js";

const domain="agent-wallet/peer-control/v1", device="agent-wallet/device-envelope/v1";
function check(ok:unknown):asserts ok { if(!ok)throw Error("INVALID_REFRESH_EVIDENCE"); }
function bytes(v:unknown,n=32) {
  check(Array.isArray(v) && v.length===n && v.every(x=>Number.isInteger(x)&&x>=0&&x<=255));return Buffer.from(v);
}
function peerBody(n:Registration,t:Task,action:string,id:string,payload:Buffer,poss=Buffer.alloc(0) as Buffer,version=map(binary(t.binding.wire,8192)).get(14)) {
  return encode(fields(domain,1,action,n.pin.environment,n.pin.instance_id,t.pair.id,id,t.wallet,
    version,"",payload,poss));
}
type Grant={id:string;task:string;wallet:string;source:string;root:string;chain:string;body:string;proof:string;boxes:string[];issued:number;expires:number};
type RetiredRefresh = {
  state: "SUPERSEDED";
  wallet: string;
  session_id: string;
  binding_hash: string;
  next_action: "start_new_refresh";
  nodes: {alias:string; state:string}[];
};
async function inspect(v:Vault,n:Registration,t:Task,target:string,version=map(binary(t.binding.wire,8192)).get(14)) {
  const id=randomUUID(),now=Date.now(),raw=peerBody(n,t,"mpc.refresh.inspect",id,Buffer.from(target),Buffer.alloc(0),version);
  const {proof}=signCommand(v.identity,{env:n.pin.environment,instance:n.pin.instance_id,wallet:t.wallet,operation:id,
    type:"mpc.refresh.inspect.v1",digest:hash(domain+"\0",raw),sequence:1,previous:zero,issued:now,expires:now+60000});
  const response=await post(n,"/v1/admin/peer-control",{body:raw.toString("base64"),proof});
  check(response.hash===(target==="active"?id:target) && response.version===version);
  return {state:response.state,payload:JSON.parse(binary(response.payload,65536).toString())};
}
export function verifiedView(grant:Pick<Grant,"id"|"source"|"root"|"chain"|"wallet"|"issued"|"expires">,nodes:Registration[],state:unknown,data:Record<string,any>){
  const desc=bytes(data.Descriptor),active=bytes(data.Active).toString("hex");
  check(!desc.equals(zero) && Array.isArray(data.Statements) && data.Statements.length===6);
  const records:{config:string;pkg:string;envelope:string;signature:string}[]=[];
  for(const [i,st] of data.Statements.entries()){
    if(st.Step===0)continue;
    const step=i+1,side=i%2,from=nodes[side].pin,to=nodes[1-side].pin;
    check(step===st.Step && records.length===i && Number.isSafeInteger(st.CheckedAt) && st.CheckedAt>=grant.issued);
    const config=bytes(st.Config),pkg=bytes(st.Package),env=bytes(st.Envelope),root=bytes(st.Root,33),chain=bytes(st.Chain);
    const prior=bytes(st.Prior),other=bytes(st.Other),signature=bytes(st.Proof.Signature,64);
    check(root.toString("hex")===grant.root && chain.toString("hex")===grant.chain &&
      !config.equals(zero) && config.toString("hex")!==grant.source && !pkg.equals(zero) && !env.equals(zero));
    if(i>0)check(records[0].config===config.toString("hex"));
    if(i>=2){
      check(prior.equals(hash("",Buffer.from(records[i-1].signature,"hex"))) && other.equals(hash("",Buffer.from(records[0].signature,"hex"))) &&
        records[side].pkg===pkg.toString("hex") && records[side].envelope===env.toString("hex"));
    }else check(prior.equals(zero)&&other.equals(zero));
    const time=Buffer.alloc(12);time.writeUInt32BE(step);time.writeBigUInt64BE(BigInt(st.CheckedAt),4);
    const parts=[desc,time,config,pkg,env,root,chain,prior,other];
    if(st.Placement && !bytes(st.Placement).equals(zero))parts.push(Buffer.from("walletd/refresh/backup-placement/v1"),bytes(st.Placement));
    const digest=hash("walletd/refresh-statement/v1\0",Buffer.concat(parts)),label="refresh-"+digest.toString("hex");
    const pub=Buffer.from(from.device_public_key,"base64");
    const header=fields(1,device,from.environment,fields("wallet",to.instance_id,grant.wallet),"ed25519",keyId(pub),from.device_version,"mpc.refresh.statement.v1",digest);
    const msg=fields(header,from.instance_id,from.device_id,from.role,fields(label,grant.id,step,grant.issued,grant.expires),fields(grant.id,label));
    const key=createPublicKey({key:Buffer.concat([Buffer.from("302a300506032b6570032100","hex"),pub]),format:"der",type:"spki"});
    check(verify(null,hash(device,encode(msg)),key,signature));
    records.push({config:config.toString("hex"),pkg:pkg.toString("hex"),envelope:env.toString("hex"),signature:signature.toString("hex")});
  }
  check(state===(records.length===6?"ACTIVE":records.length>=3?"REFRESH_RECOVERY_REQUIRED":"REFRESH_PREPARING"));
  return {active,descriptor:desc.toString("hex"),records};
}
export async function sealRefresh(n:Registration,draft:Buffer,password:Buffer,key:Buffer){
  const role=Buffer.from(n.pin.role),size=Buffer.alloc(2),version=Buffer.alloc(4);
  size.writeUInt16BE(role.length);version.writeUInt32BE(n.pin.recipient_version);
  const info=Buffer.concat([Buffer.from("agent-wallet/mpc-refresh-input/v1\0"),size,role,draft,version,Buffer.from(n.pin.recipient_id,"hex")]);
  return sealNodeInput(n.pin,info,password,key);
}
async function build(v:Vault,t:Task,nodes:Registration[],id:string,o:Record<string,string>):Promise<Grant>{
  const pre=await Promise.all(nodes.map(n=>inspect(v,n,t,"active")));
  const a=pre[0].payload,b=pre[1].payload, bound=hash("agent-wallet/wallet-peer-binding/v1\0",binary(t.binding.wire,8192));
  check(pre.every(r=>r.state==="ACTIVE") && a.binding===bound.toString("hex") && a.binding===b.binding && a.config===b.config &&
    /^[a-f0-9]{64}$/.test(a.config) && a.root===b.root && a.chain===b.chain);
  const original=v.get<{commit:{root:string;chain:string}}>("commit/"+t.id+"/"+t.aliases[1])?.commit;
  check(original?.root===a.root && original?.chain===a.chain);
  const src=Buffer.from(a.config,"hex"),parts=[src,src,bound],dest=map(binary(t.body,16384)).get(12);
  if(dest){check(Array.isArray(dest)&&dest.length===2);for(const d of dest)parts.push(d==="local"?zero:Buffer.from(d,"hex"));}
  const payload=Buffer.concat(parts),draft=hash(domain+"\0",peerBody(nodes[0],t,"mpc.wallet.refresh",id,payload));
  const boxes=await Promise.all(nodes.map(async(n,i)=>{
    const file=o[i?"recovery-b":"recovery-a"],key=file?readRecoveryKeyFile(file):recoveryKey(v,t,i);
    if(!key)throw Error("NODE_RECOVERY_KEY_REQUIRED");
    try{
      return await sealRefresh(n,draft,Buffer.alloc(0),key);
    }finally{key.fill(0);}
  }));
  const raw=peerBody(nodes[0],t,"mpc.wallet.refresh",id,payload,Buffer.concat(boxes.map(b=>hash("",b))));
  const issued=Date.now(),expires=Math.min(issued+300000,t.binding.expires);
  if(expires<=issued)throw Error("WALLET_BINDING_EXPIRED");
  const {proof}=signCommand(v.identity,{env:nodes[0].pin.environment,instance:nodes[0].pin.instance_id,wallet:t.wallet,operation:id,type:"mpc.wallet.refresh.v1",digest:hash(domain+"\0",raw),sequence:1,previous:zero,issued,expires});
  return {id,task:t.id,wallet:t.wallet,source:a.config,root:a.root,chain:a.chain,body:raw.toString("base64"),proof,boxes:boxes.map(b=>b.toString("base64")),issued,expires};
}
export async function refresh(v:Vault,cmd:string,wallet:string,o:Record<string,string>,requested?:string){
  token(wallet);
  if(requested&&!/^[a-f0-9]{64}$/.test(requested))throw Error("INVALID_REFRESH_SESSION");
  const known=requested?v.get<Grant>("refresh/"+requested):undefined;
  if(cmd==="refresh-status" && !known)throw Error("UNKNOWN_REFRESH");
  let creation:string|undefined=known?.task??o.task;
  if(!creation && o.local){const {pin}=readNode(v,o.local),scope=pin.environment+"/"+pin.instance_id+"/"+wallet;
    creation=v.get<{task:string}>("recovered-wallet/"+scope)?.task ?? v.get<string>("mpc-created/"+scope);}
  if(!creation)throw Error("CREATION_TASK_REQUIRED");
  const t=activeTask(v,creation),nodes=t.aliases.map(alias=>readNode(v,alias)),slot="refresh-current/"+t.id;
  check(t.wallet===wallet && (!o.local || o.local===t.aliases[0]) && (!o.policy || o.policy===t.aliases[1]));
  const id=requested??v.get<string>(slot)??randomBytes(32).toString("hex");
  const retirement="refresh-retired/"+id;
  const retired=v.get<RetiredRefresh>(retirement);
  if(retired){check(retired.wallet===wallet);return retired;}
  let grant=v.get<Grant>("refresh/"+id);
  if(!grant){
    if(bindingRenewalWriter(v,t.id))throw Error("BINDING_RENEWAL_PENDING");
    const proposed=await build(v,t,nodes,id,o);
    grant=v.transaction(()=>{
      const current=v.get<string>(slot);if(current && current!==id)throw Error("REFRESH_PENDING");
      if(v.get("rotation/active")||v.get("handover/stopped"))throw Error("OWNER_SIGNER_CHANGED");
      v.assertCurrentSigner();const stored=v.get<Grant>("refresh/"+id);if(stored)return stored;
      if(bindingRenewalWriter(v,t.id))throw Error("BINDING_RENEWAL_PENDING");
      if(activeTask(v,t.id).binding.wire!==t.binding.wire)throw Error("WALLET_BINDING_CHANGED");
      const active=activeConfig(v,t);
      if(active && active.config!==proposed.source)throw Error("REFRESH_SOURCE_CHANGED");
      v.set(slot,id);v.set("refresh/"+id,proposed);return proposed;
    });
  }
  check(grant.wallet===wallet && grant.task===t.id);
  const original=grant, originalVersion=map(binary(original.body,8192)).get(9);
  const binding=binary(t.binding.wire,8192), newerBinding=BigInt(map(binding).get(14))>BigInt(originalVersion);
  const result=await Promise.all(nodes.map(async(n,i)=>{
    try{
      if(cmd==="refresh" && !newerBinding){
        const r=await post(n,"/v1/admin/wallets/"+wallet+":refresh",{body:original.body,proof:original.proof,sealed_input:original.boxes[i]},"POST",wallet);
        check(r.hash===id);
      }
      const r=await inspect(v,n,t,id,originalVersion),view=verifiedView(original,nodes,r.state,r.payload);
      check(view.records.length===6 || view.active===(view.records.length>=(i?4:5)?view.records[0].config:original.source));
      v.set("refresh-evidence/"+id+"/"+t.aliases[i],{state:r.state,raw:r.payload});
      const record=view.records[i];
      const backup_catalog=view.records.length===6 && await captureBackup(v,t,t.aliases[i],{session:id,config:record.config,backup:record.pkg,root:original.root,chain:original.chain});
      return {alias:t.aliases[i],...view,backup_catalog};
    }catch(e){return {alias:t.aliases[i],reason:e instanceof Error?e.message:"TRANSPORT_ERROR"};}
  }));
  const [a,b]=result;
  // In older vaults a completed renewal could fence an entirely undelivered refresh.
  // Both nodes must lack that exact session and agree on the new binding and unchanged source.
  if(newerBinding && v.get(slot)===id && result.every(n=>n.reason==="NODE_REJECTED_NOT_FOUND")){
    const digest=hash("agent-wallet/wallet-peer-binding/v1\0",binding).toString("hex");
    const observations=await Promise.all(nodes.map(async(n,i)=>{
      try{
        const live=await inspect(v,n,t,"active");
        check(live.state==="ACTIVE" && live.payload.binding===digest && live.payload.config===original.source &&
          live.payload.root===original.root && live.payload.chain===original.chain);
        return {alias:t.aliases[i],state:"VERIFIED_ABSENT"};
      }catch(e){return {alias:t.aliases[i],state:"UNCONFIRMED",reason:e instanceof Error?e.message:"TRANSPORT_ERROR"};}
    }));
    if(observations.every(n=>n.state==="VERIFIED_ABSENT")){
      const evidence:RetiredRefresh={wallet,session_id:id,state:"SUPERSEDED",binding_hash:digest,next_action:"start_new_refresh",nodes:observations};
      return v.transaction(()=>{
        const previous=v.get<RetiredRefresh>(retirement);
        if(previous)return previous;
        if(activeTask(v,t.id).binding.wire!==t.binding.wire || v.get(slot)!==id)throw Error("REFRESH_PROGRESS_CHANGED");
        v.set(retirement,evidence);v.remove(slot);return evidence;
      });
    }
    return {wallet,session_id:id,state:"PENDING",nodes:result,binding_checks:observations};
  }
  const complete="records" in a && "records" in b && a.records.length===6 && b.records.length===6 && a.descriptor===b.descriptor && JSON.stringify(a.records)===JSON.stringify(b.records);
  if(complete)v.transaction(()=>{
    if(v.get(slot)!==id)return;
    if(a.active===a.records[0].config && b.active===a.active)v.set("active-config/"+t.id,{config:a.active,session:id,pair:t.pair.id});
    v.remove(slot);
  });
  return {wallet,session_id:id,state:complete?"COMPLETE":"PENDING",...(complete?{completed_config:a.records[0].config}:{}),nodes:result};
}
