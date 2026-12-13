import { randomUUID } from "node:crypto";
import { readPacket } from "./recovery-catalog.js";
import type { Vault } from "../state/vault.js";
import { readNode, token, type Registration } from "../nodes/registry.js";
import { post } from "../nodes/transport.js";
import { binary, map } from "../protocol/binding.js";
import { encode, fields, hash, signCommand, zero } from "../protocol/wire.js";
import { check, chained, loadRecovery, operation, peerBody, peerDomain, recordCBOR, savedPair, type Recovery } from "./recovery-pair.js";
import { fetchPermit } from "./recovery-server.js";
import { activeTask, readRecoveryKeyFile, recoveryKey } from "./tasks.js";
import { newBinding, type Pair } from "./grant.js";
import { sealRefresh, verifiedView } from "./refresh.js";
import { unlockBody } from "./mpc-unlock.js";
import { walletPassword } from "./password.js";

export type Replacement={id:string;wallet:string;pair:string;version:number;wireBinding:string;issued:number;expires:number;
 source:string;chain:string;root:string;body:string;proof:string;boxes:string[];useServer:boolean};
export function replacement(v:Vault,r:Recovery){
  const saved=v.get<Replacement>("replacement/"+r.id);check(saved,"REPLACEMENT_REQUIRED");return saved;
}
export function currentConfig(v:Vault,r:Recovery){
  const cfg=v.get<string>("replacement-active/"+r.id);check(cfg,"DUAL_COMMIT_REQUIRED");return cfg;
}
async function build(v:Vault,r:Recovery,pair:Pair,nodes:Registration[],o:Record<string,string>){
  const t=activeTask(v,r.task),source=r.evidence.source,old=map(binary(t.binding.wire,8192));
  const [a,b]=nodes,issued=Date.now(),ttl=Number(o["binding-ttl"]??86400);
  check(Number.isSafeInteger(ttl)&&ttl>=60&&ttl<=31536000,"INVALID_BINDING_TTL");
  const fresh=newBinding(a.pin,b.pin,pair,r.wallet,t.binding.keyRef,issued,issued+ttl*1000);
  const wm=map(binary(fresh.wire,8192)),version=r.freeze.BindingVersion+1;
  for(const k of [9,10,11,12,13])wm.set(k,old.get(k));
  wm.set(14,version);wm.set(15,Buffer.from(r.freeze.Binding));
  const authority=r.evidence.authority.binding as Record<string,unknown>;
  const binding={...authority,InstanceBindingHash:[...wm.get(6)],Devices:{Local:r.freeze.NewLocal,Policy:(authority.Devices as Record<string,unknown>).Policy},
    Version:version,PreviousHash:r.freeze.Binding,IssuedAt:issued,ExpiresAt:fresh.expires};
  const task=map(binary(t.body,16384)),prot=task.get(11)[1],dest=task.get(12);
  const useServer=!o["source-file"];
  if(useServer)check(source.endpoint && source.manifest && o.ca,"OFF_DEVICE_BACKUP_REQUIRED");
  else readPacket(o["source-file"],source.package_id);
  const transfer={Freeze:r.freeze,Source:source.source,Package:source.package_id,Binding:binding,PolicyProtection:{Provider:prot[2],KeyRef:prot[3]},
    ...(dest?{Destinations:{Local:dest[0],Policy:dest[1]}}:{}),...(useServer?{SourceProfile:source.manifest!.Package.Placement.Profile}:{})};
  const data=encode(fields("agent-wallet/recovery/local/transfer/"+(dest?"v2":"v1"),recordCBOR(transfer)));
  const id=operation(r.id,"replace"),command=(poss?:Buffer)=>peerBody(a,pair.id,id,"mpc.recovery.replace",r.wallet,version,data,poss);
  const draft=hash(peerDomain+"\0",command()),boxes:Buffer[]=[];
  for(const [i,n] of nodes.entries()){
    const side=i?"b":"a";
    const key=o["recovery-"+side]?readRecoveryKeyFile(o["recovery-"+side]):recoveryKey(v,t,i);
    check(key,"NODE_RECOVERY_KEY_REQUIRED");
    try{
      const protection=i?prot[3]:source.source.Protection.KeyRef;
      check(hash("agent-wallet/mpc-recovery-id/v1\0",key).toString("hex")===protection,"RECOVERY_KEY_MISMATCH");
      const pw=await walletPassword(v,n,r.wallet,o["password-"+side+"-fd"]);
      try{boxes.push(await sealRefresh(n,draft,pw,key));}finally{pw.fill(0);}
    }finally{key.fill(0);}
  }
  const raw=command(Buffer.concat(boxes.map(b=>hash("",b)))),expires=issued+300000;
  const {proof}=signCommand(v.identity,{env:a.pin.environment,instance:a.pin.instance_id,wallet:r.wallet,operation:id,
    type:"mpc.recovery.replace.v1",digest:hash(peerDomain+"\0",raw),sequence:1,previous:zero,issued,expires});
  return {id,wallet:r.wallet,pair:pair.id,version,wireBinding:encode(wm).toString("base64"),issued,expires,source:source.config_id,chain:Buffer.from(source.source.Chain).toString("hex"),
    root:Buffer.from(source.source.Root).toString("hex"),body:raw.toString("base64"),proof,boxes:boxes.map(b=>b.toString("base64")),useServer,
  } satisfies Replacement;
}
export async function readPeer(v:Vault,n:Registration,wallet:string,pair:string,version:number,action:string,payload:Buffer){
  const id=randomUUID(),now=Date.now(),raw=peerBody(n,pair,id,action,wallet,version,payload);
  const {proof}=signCommand(v.identity,{env:n.pin.environment,instance:n.pin.instance_id,wallet,operation:id,type:action+".v1",
    digest:hash(peerDomain+"\0",raw),sequence:1,previous:zero,issued:now,expires:now+60000});
  return post(n,"/v1/admin/peer-control",{body:raw.toString("base64"),proof});
}
export async function recoveryReplace(v:Vault,cmd:string,wallet:string,o:Record<string,string>){
  const r=loadRecovery(v,wallet,o.recovery),pair=savedPair(v,r),nodes=[readNode(v,r.local),readNode(v,r.policy)];
  let saved=v.get<Replacement>("replacement/"+r.id);
  if(!saved){
    check(cmd==="replace","REPLACEMENT_REQUIRED");
    const value=await build(v,r,pair,nodes,o);
    v.transaction(()=>{check(!v.get("replacement/"+r.id),"CONCURRENT_REPLACEMENT");v.set("replacement/"+r.id,value);});saved=value;
  }
  const g=saved;
  if(cmd==="unlock"){
    const i=[r.local,r.policy].indexOf(o.node),id=token(o.operation),ttl=Number(o.seconds??300),cfg=currentConfig(v,r);
    check(i>=0&&Number.isSafeInteger(ttl)&&ttl>0&&ttl<=86400,"INVALID_RECOVERY_LEASE");
    const n=nodes[i],slot="recovery-unlock/"+r.id+"/"+n.pin.instance_id+"/"+id;
    let packet=v.get<{body:string;ttl:number}>(slot);
    if(!packet){
      const pw=await walletPassword(v,n,wallet,o[i?"password-b-fd":"password-a-fd"]);
      try{const bytes=await unlockBody(n.pin,pair.id,wallet,g.version,id,cfg,ttl,pw,"mpc.recovery.unlock");
        packet={body:bytes.toString("base64"),ttl};const p=packet;v.transaction(()=>{check(!v.get(slot),"CONCURRENT_UNLOCK");v.set(slot,p);});
      }finally{pw.fill(0);}
    }
    check(packet.ttl===ttl);const raw=binary(packet.body,16384);
    return chained(v,n,id,"/v1/admin/peer-control",raw,peerDomain,"mpc.recovery.unlock.v1",out=>{
      const lease=JSON.parse(binary(out.payload,2048).toString());check(out.state==="WALLET_UNLOCKED"&&out.hash===hash(peerDomain+"\0",raw).toString("hex")&&lease.active_config_id===cfg&&lease.wallet_id===wallet&&lease.instance_id===n.pin.instance_id);
    },wallet);
  }
  const results=await Promise.all(nodes.map(async(n,i)=>{
    const alias=i?r.policy:r.local;
    try{
      if(cmd==="replace" && !v.get("replacement-staged/"+g.id+"/"+alias)){
        const extra=i?{}:g.useServer?{permit:await fetchPermit(v,r,n,readNode(v,r.oldLocal),o.ca)}:
          {package:readPacket(o["source-file"],r.evidence.source.package_id).toString("base64")};
        const out=await post(n,"/v1/admin/recovery/local:replace",{body:g.body,proof:g.proof,sealed_input:g.boxes[i],...extra},"POST",wallet);
        check(out.hash===g.id&&["REPLACEMENT_STAGED","DEVICE_REPLACED_RECOVERY_LOCKED"].includes(String(out.state)));
        v.set("replacement-staged/"+g.id+"/"+alias,out.state);
      }
      const receipt=await readPeer(v,n,wallet,g.pair,g.version,"mpc.refresh.inspect",Buffer.from(g.id));
      check(receipt.hash===g.id&&receipt.version===g.version);
      const data=JSON.parse(binary(receipt.payload,65536).toString()),view=verifiedView(g,nodes,receipt.state,data);
      v.set("replacement-evidence/"+g.id+"/"+alias,data);
      return {alias,state:String(receipt.state),view};
    }catch(e){return {alias,state:"UNCONFIRMED",reason:e instanceof Error?e.message:"NODE_QUERY_FAILED"};}
  }));
  const [left,right]=results.map(x=>x.view);
  if(left&&right&&left.records.length===6&&right.records.length===6){
    check(left.active===left.records[0].config && right.active===left.active && left.descriptor===right.descriptor&&
      JSON.stringify(left.records)===JSON.stringify(right.records),"REPLACEMENT_RECEIPTS_DISAGREE");
    v.set("replacement-active/"+r.id,left.active);
    return {wallet,recovery_id:r.id,session_id:g.id,state:"DEVICE_REPLACED_RECOVERY_LOCKED",config:left.active,nodes:results};
  }
  return {wallet,recovery_id:r.id,session_id:g.id,state:"PENDING",nodes:results};
}
