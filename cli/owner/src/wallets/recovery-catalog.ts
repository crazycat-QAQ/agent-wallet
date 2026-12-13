import { type BackupEndpoint, type BackupObject } from "./recovery-server.js";
import { map, binary } from "../protocol/binding.js";
import { randomUUID } from "node:crypto";
import { readFileSync, openSync, closeSync, fstatSync, constants } from "node:fs";
import type { Vault } from "../state/vault.js";
import { readNode, token, type Registration } from "../nodes/registry.js";
import { post } from "../nodes/transport.js";
import { fields, encode, hash, signCommand, zero } from "../protocol/wire.js";
import { activeConfig, activeTask, type Task } from "./tasks.js";

const domain = "agent-wallet/local-management-body/v1";
type Expected = { session: string; config: string; backup: string; root: string; chain: string };
export type Source = { Environment:string; Wallet:string; KeyRef:string; Role:string; Creation:string;
  LocalInstance:string; PolicyInstance:string; LocalParty:string; PolicyParty:string; Session:string;
  Root:number[]; Config:number[]; Chain:number[]; Protection:{Provider:string;KeyRef:string} };
type Item = { package_id:string; key_ref:string; role:string; config_id:string; source:Source;
  endpoint?:BackupEndpoint; manifest?:{Package:{Placement:{Profile:string;Receipt:{Object:BackupObject;GrantVersion:number}}};LastCheck?:{State:string}} };
export function hexBytes(b: unknown, size: number) {
  if (!Array.isArray(b) || b.length!==size || b.some(x=>!Number.isInteger(x)||x<0||x>255)) throw Error("INVALID_RECOVERY_EVIDENCE");
  return Buffer.from(b).toString("hex");
}
async function read(v:Vault,n:Registration,wallet:string,suffix:string,action:string,recovery="",original="",cursor=""){
  const p=n.pin,id=randomUUID(),now=Date.now();
  const body=fields(domain,1,action,p.environment,p.instance_id,wallet,id,recovery,"",0,0,"",Buffer.alloc(33),zero,zero,zero,original);
  if(action==="wallet.backup-list"){if(cursor)body.set(18,cursor);body.set(19,4);}
  const raw=encode(body);
  const {proof}=signCommand(v.identity,{env:p.environment,instance:p.instance_id,wallet,operation:id,type:action+".v1",
    digest:hash(domain+"\0",raw),issued:now,expires:now+60000,sequence:1,previous:zero});
  const out=await post(n,"/v1/admin/wallets/"+wallet+":"+suffix,{body:raw.toString("base64"),proof});
  if(action==="wallet.backup-list" ? out.operation_id!==id :
    out.query_id!==id || out.wallet_id!==wallet || out.environment!==p.environment || out.instance_id!==p.instance_id || out.role!==p.role)
    throw Error("RECOVERY_QUERY_MISMATCH");
  return out;
}
export function progress(v:Vault,node:Registration,wallet:string,recovery="",operation=""){
  if(recovery)token(recovery);
  if(operation && (!recovery || !token(operation)))throw Error("RECOVERY_ID_REQUIRED");
  return read(v,node,token(wallet),"recovery-progress","wallet.recovery-progress",recovery,operation);
}
function catalogKey(t:Task,alias:string,e:Expected){return ["recovery-catalog",t.id,alias,e.config,e.backup].join("/");}
export function expectedBackup(v:Vault,t:Task,alias:string):Expected{
  const side=t.aliases.indexOf(alias);
  if(side<0)throw Error("WALLET_SCOPE_MISMATCH");
  const original=side===0 && t.replacement?t.replacement.originalLocal:alias;
  const commit=v.get<{commit:Expected}>("commit/"+t.id+"/"+original)?.commit;
  if(!commit)throw Error("CREATION_RECEIPT_REQUIRED");
  const active=activeConfig(v,t);
  if(!active)return commit;
  type Evidence={Statements:{Package:number[]}[]};
  const evidence=active.session===t.replacement?.session?
    v.get<Evidence>("replacement-evidence/"+active.session+"/"+alias):
    v.get<{raw:Evidence}>("refresh-evidence/"+active.session+"/"+alias)?.raw;
  if(!evidence)throw Error("REFRESH_RECEIPT_REQUIRED");
  return {...commit,session:active.session,config:active.config,backup:hexBytes(evidence.Statements[side]?.Package,32)};
}
export function checkItem(item:Item,t:Task,nodes:Registration[],i:number,e:Expected){
  const s=item.source,p=nodes[i].pin;
  if(item.package_id!==e.backup||item.config_id!==e.config||item.key_ref!==t.binding.keyRef||item.role!==p.role||
     !s||s.Environment!==p.environment||s.Wallet!==t.wallet||s.KeyRef!==t.binding.keyRef||s.Creation!==t.id||
     s.LocalInstance!==nodes[0].pin.instance_id||s.PolicyInstance!==nodes[1].pin.instance_id||s.Role!==p.role||
     s.Session!==e.session||hexBytes(s.Config,32)!==e.config||hexBytes(s.Root,33)!==e.root||hexBytes(s.Chain,32)!==e.chain)
    throw Error("BACKUP_SOURCE_MISMATCH");
  const profile=map(binary(t.body,16384)).get(12)?.[i]??"local";
  if((item.manifest?.Package.Placement.Profile??"local")!==profile || (profile!=="local" && (!item.endpoint || hash("walletd/backup/endpoint/v1\0",Buffer.from(JSON.stringify(item.endpoint))).toString("hex")!==profile)))throw Error("BACKUP_ENDPOINT_MISMATCH");
  if(item.manifest && (item.manifest.Package.Placement.Receipt.Object.Package!==e.backup || item.manifest.LastCheck?.State==="VERIFY_FAILED"))
    throw Error("BACKUP_PLACEMENT_INVALID");
}
async function capture(v:Vault,t:Task,alias:string,e:Expected){
  const slot=catalogKey(t,alias,e),saved=v.get<Item>(slot);
  const i=t.aliases.indexOf(alias),nodes=t.aliases.map(a=>readNode(v,a));
  if(saved){checkItem(saved,t,nodes,i,e);return saved;}
  let cursor="";
  do{
    const page=await read(v,nodes[i],t.wallet,"list-backups","wallet.backup-list","","",cursor);
    if(page.backups!==undefined && !Array.isArray(page.backups))throw Error("INVALID_BACKUP_PAGE");
    const item=(page.backups as Item[]|undefined)?.find(x=>x.package_id===e.backup);
    if(item){checkItem(item,t,nodes,i,e);v.set(slot,item);return item;}
    const next=page.next_cursor;
    if(next===undefined)break;
    if(typeof next!=="string"||!/^[a-f0-9]{64}$/.test(next)||next<=cursor)throw Error("INVALID_BACKUP_CURSOR");
    cursor=next;
  }while(cursor);
  throw Error("BACKUP_NOT_IN_INVENTORY");
}
export async function captureBackup(v:Vault,t:Task,alias:string,e:Expected){
  try{await capture(v,t,alias,e);return {state:"SAVED"};}
  catch(err){return {state:"PENDING",reason:err instanceof Error?err.message:"NODE_QUERY_FAILED"};}
}
export function readPacket(path:string,digest:string){
  const fd=openSync(path,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
  try {
    const st=fstatSync(fd);
    if(!st.isFile()||st.size<=0||st.size>65536)throw Error("INVALID_BACKUP_FILE");
    const data=readFileSync(fd);
    if(data.length<=32768 && hash("",data).toString("hex")===digest)return data;
    if(data[0]!==123)throw Error("BACKUP_FILE_MISMATCH");
    let envelope;
    try{envelope=JSON.parse(data.toString());}catch{throw Error("INVALID_BACKUP_FILE");}
    if(envelope?.Version!==1)throw Error("INVALID_BACKUP_FILE");
    const ciphertext=binary(envelope.Ciphertext,32768);
    if(hash("",ciphertext).toString("hex")!==digest)throw Error("BACKUP_FILE_MISMATCH");
    return ciphertext;
  }finally{closeSync(fd);}
}
export async function selectSource(v:Vault,t:Task,file?:string){
  const nodes=t.aliases.map(a=>readNode(v,a)),e=expectedBackup(v,t,t.aliases[0]);
  const b=await progress(v,nodes[1],t.wallet),item=v.get<Item>(catalogKey(t,t.aliases[0],e));
  if(!item)throw Error("OFF_DEVICE_BACKUP_CATALOG_REQUIRED");
  checkItem(item,t,nodes,0,e);
  const binding=Buffer.from(t.binding.wire,"base64");
  if(b.state!=="ACTIVE"||b.config!==e.config||b.pair_id!==t.pair.id||b.binding_hash!==hash("agent-wallet/wallet-peer-binding/v1\0",binding).toString("hex")||
    hexBytes(b.root,33)!==e.root||hexBytes(b.chain,32)!==e.chain)throw Error("POLICY_SOURCE_MISMATCH");
  if(file)readPacket(file,e.backup);
  if(!file && !item.endpoint)throw Error("OFF_DEVICE_BACKUP_FILE_REQUIRED");
  return {source:item,authority:b};
}
export async function catalogCommand(v:Vault,cmd:string,wallet:string,o:Record<string,string>){
  token(wallet);
  if(cmd==="status")return progress(v,readNode(v,token(o.node)),wallet,o.recovery,o.operation);
  const t=activeTask(v,token(o.task));
  if(t.wallet!==wallet)throw Error("WALLET_SCOPE_MISMATCH");
  if(cmd==="source")return selectSource(v,t,o["source-file"]);
  return Promise.all(t.aliases.map(alias=>capture(v,t,alias,expectedBackup(v,t,alias))));
}
