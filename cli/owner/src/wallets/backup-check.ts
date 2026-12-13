import {randomUUID} from "node:crypto";
import {type Vault} from "../state/vault.js";
import {token,readNode,checkSecretRecipient} from "../nodes/registry.js";
import {post} from "../nodes/transport.js";
import {reserve,acknowledge,releaseExpired} from "../nodes/sequence.js";
import {managementRequest,operationLookup,operationReceipt,type RemoteAction} from "../protocol/remote-management.js";
import {map,binary} from "../protocol/binding.js";
import {encode,hash,zero} from "../protocol/wire.js";
import {activeTask,readRecoveryKeyFile,recoveryKey} from "./tasks.js";
import {expectedBackup} from "./recovery-catalog.js";

type Target={wallet:string;version:string;pkg:string;config?:string;source:string};
type Saved=Target&{packet:{body:string;proof:string;sealed_input?:string};hash:string;expires:number;settled?:boolean;retired?:boolean};
const clock=()=>{const issued=Date.now();return {issued,expires:issued+60000};};
function target(v:Vault,scope:string,alias:string,wallet:string,o:Record<string,string>):Target{
  const version=o["wallet-version"];
  if(!/^[1-9][0-9]{0,18}$/.test(version)||BigInt(version)>=1n<<63n)throw Error("WALLET_VERSION_REQUIRED");
  let pkg=o["package-hash"],config:string|undefined;
  const source=token(o["backup-operation"]??o.task);
  if(o.task){
    if(o["backup-operation"])throw Error("USAGE");
    const t=activeTask(v,source),i=t.aliases.indexOf(alias);
    if(t.wallet!==wallet||i<0)throw Error("WALLET_SCOPE_MISMATCH");
    const expected=expectedBackup(v,t,alias);
    config=expected.config;
    if(pkg&&pkg!==expected.backup)throw Error("BACKUP_PACKAGE_MISMATCH");
    pkg=expected.backup;
  }else{
    const saved=v.get<{wallet:string;command:string;receipt?:{result:{package_hash:string}}}>("local-operation/"+scope+"/"+source);
    if(saved?.wallet!==wallet||saved.command!=="backup"||!saved.receipt || pkg&&pkg!==saved.receipt.result.package_hash)throw Error("BACKUP_PACKAGE_MISMATCH");
    pkg=saved.receipt.result.package_hash;
  }
  if(!/^[a-f0-9]{64}$/.test(pkg))throw Error("INVALID_PACKAGE_HASH");
  return {wallet,version,pkg,config,source};
}
function action(t:Target,id:string,health:boolean):RemoteAction {
  const q={wallet:t.wallet,operation:id,version:BigInt(t.version),packageHash:Buffer.from(t.pkg,"hex")};
  return t.config?{...q,action:health?"mpc.backup-health":"mpc.verify-stored",config:Buffer.from(t.config,"hex")}:
    {...q,action:health?"wallet.backup-health":"wallet.verify-stored"};
}
async function perNode(v:Vault,alias:string,cmd:string,wallet:string,o:Record<string,string>){
  const n=readNode(v,alias),pin=n.pin,scope=pin.environment+"/"+pin.instance_id;
  if(cmd==="verify-backup")checkSecretRecipient(n,wallet);
  const id=token(o.operation??(cmd==="backup-health"?randomUUID():undefined)),slot="backup-check/"+scope+"/"+id;
  let saved=v.get<Saved>(slot);
  if(saved && (saved.wallet!==wallet||o["wallet-version"]&&o["wallet-version"]!==saved.version||
    (o.task??o["backup-operation"]) && (o.task??o["backup-operation"])!==saved.source || o["package-hash"]&&o["package-hash"]!==saved.pkg))throw Error("BACKUP_OPERATION_CONFLICT");
  if(cmd==="backup-status"&&!saved)throw Error("UNKNOWN_BACKUP_CHECK");
  const t=saved??target(v,scope,alias,wallet,o);
  const base="/v1/admin/wallets/"+wallet+":";
  if(cmd==="backup-health"){
    const q=action(t,randomUUID(),true),msg=await managementRequest(v.identity,pin,q,{},{...clock(),sequence:1,previous:zero});
    const out=await post(n,base+(t.config?"mpc-backup-health":"backup-health"),msg);
    const health=out.health as {state?:string;operation_id?:string};
    if(out.package_hash!==t.pkg||out.query_id!==q.operation||out.body_hash!==hash("agent-wallet/local-management-body/v1\0",binary(msg.body,8192)).toString("hex")||
       out.instance_id!==pin.instance_id||out.wallet_id!==wallet||out.environment!==pin.environment||out.role!==pin.role||health?.operation_id!==q.operation||typeof health.state!=="string")
      throw Error("BACKUP_HEALTH_MISMATCH");
    return out;
  }
  const q=action(t,id,false);
  if(!saved){
    const head=v.get<{sequence:number;hash:string}>("head/"+scope);if(!head)throw Error("NODE_PROGRESS_REQUIRED");
    const fd=o[pin.role==="local"?"recovery-a":"recovery-b"];
    const key=fd?readRecoveryKeyFile(fd):t.config?
      recoveryKey(v,activeTask(v,t.source),pin.role==="local"?0:1):v.readRecoveryKey(pin,wallet,t.source);
    if(!key)throw Error("NODE_RECOVERY_KEY_REQUIRED");
    try{
      const now=clock(),message=await managementRequest(v.identity,pin,q,{recovery:key},{...now,sequence:head.sequence+1,previous:Buffer.from(head.hash,"hex")});
      const digest=hash("agent-wallet/owner-command/v1",encode(map(binary(message.proof,8192)).get(1))).toString("hex");
      reserve(v,scope,slot,(sequence,last)=>{
        if(sequence!==head.sequence+1||last!==head.hash||v.get(slot))throw Error("NODE_PROGRESS_CONFLICT");
        v.set(slot,{...t,packet:message,hash:digest,expires:now.expires});return {...message,hash:digest};
      });
      saved=v.get<Saved>(slot)!;
      if(saved.hash!==digest)throw Error("BACKUP_OPERATION_CONFLICT");
    }finally{key.fill(0);}
  }
  const packet=saved.packet,raw=binary(packet.body,8192),query=randomUUID(),expired=Date.now()>=saved.expires;
  let receipt=operationReceipt(await post(n,"/v1/admin/operations:read",operationLookup(v.identity,pin,q,raw,query,clock(),expired)),pin,q,raw,query,expired);
  if(receipt.phase==="UNOBSERVED"){
    if(saved.retired)return {...receipt,next_action:"use_new_operation_id"};
    if(expired){
      const p=receipt.progress as {observed_at_ms:number;head_sequence:string;head_hash:string}|undefined;
      if(p && p.observed_at_ms>=saved.expires){
        releaseExpired(v,scope,saved.hash,p.head_sequence,p.head_hash,()=>v.set(slot,{...saved,retired:true}),()=>v.get<Saved>(slot)?.retired===true);
        return {...receipt,next_action:"use_new_operation_id"};
      }
    }else if(cmd==="verify-backup")receipt=operationReceipt(await post(n,base+(t.config?"mpc-verify-backup":"verify-stored-backup"),packet,"POST",wallet),pin,q,raw);
  }
  if(receipt.phase==="COMPLETED"||receipt.phase==="FAILED")
    acknowledge(v,scope,{...packet,hash:saved.hash,intent:slot},()=>v.set(slot,{...saved,settled:true,receipt}),()=>v.get<Saved>(slot)?.settled===true);
  return receipt;
}
export async function backupCheck(v:Vault,cmd:string,wallet:string,o:Record<string,string>){
  token(wallet);
  const aliases=o.node?[token(o.node)]:o.task?activeTask(v,o.task).aliases:[];
  if(!aliases.length)throw Error("NODE_OR_TASK_REQUIRED");
  return {wallet,nodes:await Promise.all(aliases.map(async alias=>{
    try{return {alias,result:await perNode(v,alias,cmd,wallet,o)};}catch(e){return {alias,state:"UNCONFIRMED",reason:e instanceof Error?e.message:"TRANSPORT_ERROR"};}
  }))};
}
