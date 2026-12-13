import { createPrivateKey, generateKeyPairSync, randomUUID, type KeyObject } from "node:crypto";
import { credentialVersion, keyId, publicKey, type Vault } from "./vault.js";
import { checkFormerLocals, commandProgress, recheckFormerLocals, type FormerLocals } from "../nodes/command-progress.js";
import { readNode, token, type Registration } from "../nodes/registry.js";
import { acknowledge, releaseExpired, reserve } from "../nodes/sequence.js";
import { post } from "../nodes/transport.js";
import { fields, encode, hash, signCommand } from "../protocol/wire.js";

type Head = {sequence:number; hash:string; pending?:{hash:string;intent:string}};
type Entry = {alias:string; scope:string; version:string; operation:string; query:string; verified?:boolean};
type Rotation = {operation:string; entries:Entry[]; candidate:string};
type Packet = {body:string; proof:string; hash:string; expires:number; payload:Record<string,string>};

function next(e:Entry) { return String(BigInt(e.version)+1n); }
function start(v:Vault, id:string,checked?:FormerLocals):Rotation {
  return v.transaction(()=>{
    v.assertCurrentSigner();
    const active=v.get<Rotation>("rotation/active");
    if(active){if(active.operation!==id)throw Error("OWNER_ROTATION_PENDING");return active;}
    recheckFormerLocals(v,checked);
    const entries=v.registeredAliases().map(alias=>{
      const {pin}=readNode(v,alias),scope=pin.environment+"/"+pin.instance_id;
      const head=v.get<Head>("head/"+scope);
      if(!head || head.pending)throw Error("NODE_PROGRESS_REQUIRED");
      return {alias,scope,version:credentialVersion(v.identity,pin.environment,pin.instance_id),operation:randomUUID(),query:randomUUID()};
    });
    const bootstrap=v.db.prepare("SELECT name FROM vault WHERE name LIKE 'bootstrap/%'").all();
    if(bootstrap.some(row=>!entries.some(e=>"bootstrap/"+e.alias===row.name)))throw Error("NODE_REGISTRATION_REQUIRED");
    if(!entries.length || new Set(entries.map(e=>e.scope)).size!==entries.length)throw Error("ROTATION_TARGETS_INVALID");
    const key=generateKeyPairSync("ed25519").privateKey.export({format:"der",type:"pkcs8"});
    try{
      const state={operation:id,entries,candidate:key.toString("base64")};
      v.set("rotation/active",state);return state;
    }finally{key.fill(0);}
  });
}
function prepare(v:Vault,n:Registration,e:Entry,key:KeyObject,record:string,intent:string,resolve:boolean,originalHash:string) {
  const {pin}=n;
  const operation=resolve?e.query:e.operation;
  const credential=resolve?next(e):e.version;
  const pub=publicKey(key);
  const raw=resolve?encode(fields(1,pin.instance_id,operation,"",e.operation,"owner",Buffer.from(originalHash,"hex"))):
    encode(fields(1,pin.instance_id,operation,BigInt(e.version),BigInt(record),BigInt(next(e)),pub));
  const digest=hash(resolve?"agent-wallet/rotation-resolution-body/v1":"agent-wallet/owner-rotation-body/v1",raw);
  return reserve(v,e.scope,intent,(sequence,previous)=>{
    const issued=Date.now(),expires=issued+300000;
    const c={env:pin.environment,instance:pin.instance_id,operation,credential:BigInt(credential),
      type:resolve?"credential.rotation.resolve.v1":"owner.rotate.v1",digest,issued,expires,sequence,previous:Buffer.from(previous,"hex")};
    const signed=signCommand(resolve?key:v.identity,c);
    const payload:Record<string,string>={instance_id:pin.instance_id,operation_id:e.operation,proof:signed.proof};
    if(resolve)Object.assign(payload,{query_id:e.query,body_hash:Buffer.from(originalHash,"hex").toString("base64")});
    else Object.assign(payload,{expected_credential_version:e.version,expected_record_version:record,public_key:pub.toString("base64"),
      new_proof:signCommand(key,{...c,credential:BigInt(next(e))}).proof});
    const packet={...signed,body:digest.toString("hex"),expires,payload};
    v.set(intent,packet);return packet;
  });
}
function validReceipt(r:Record<string,unknown>,n:Registration,e:Entry,k:KeyObject) {
  const pub=publicKey(k);
  if(r.instance_id!==n.pin.instance_id || r.operation_id!==e.operation || r.kind!=="owner" || r.applied!==true ||
      r.previous_version!==e.version || r.owner_version!==next(e) || r.public_key!==pub.toString("hex") ||
      r.key_id!==keyId(pub).toString("hex"))throw Error("ROTATION_RECEIPT_MISMATCH");
}
async function reconcile(v:Vault,state:Rotation,e:Entry,key:KeyObject) {
  const n=readNode(v,e.alias,state.operation),base="rotation/request/"+state.operation+"/"+e.alias,read=base+"/resolve";
  const done=v.get<boolean>(read+"/verified");
  if(done)return;
  let original=v.get<Packet>(base);
  let progress: Awaited<ReturnType<typeof commandProgress>>;
  if(original){
    try{progress=await commandProgress(n,key,next(e));}
    catch{progress=await commandProgress(n,v.identity,e.version);}
  }else progress=await commandProgress(n,v.identity,e.version);
  let head=v.get<Head>("head/"+e.scope)!;
  function matches(){return progress.head_sequence===String(head.sequence) && progress.head_hash===head.hash;}
  function applied(p:Packet){return progress.head_sequence===String(head.sequence+1) && progress.head_hash===p.hash;}
  if(progress.owner_version===e.version){
    if(!matches())throw Error("NODE_PROGRESS_CONFLICT");
    if(original && original.expires<=Date.now()){
      releaseExpired(v,e.scope,original.hash,progress.head_sequence,progress.head_hash,()=>v.remove(base));
    }
    const slot=prepare(v,n,e,key,progress.record_version,base,false,"");
    original=v.get<Packet>(base)!;
    const result=await post(n,"/v1/admin/owner:rotate",original.payload);
    validReceipt(result,n,e,key);
    progress=await commandProgress(n,key,next(e));
    if(!applied(original))throw Error("NODE_PROGRESS_CONFLICT");
    acknowledge(v,e.scope,slot,()=>{});
  }else if(original && head.pending?.intent===base && applied(original)){
    acknowledge(v,e.scope,{...original,intent:base},()=>{});
  }
  if(!original)throw Error("MISSING_ROTATION_ORIGINAL");
  head=v.get<Head>("head/"+e.scope)!;
  let resolution=v.get<Packet>(read);
  if(resolution && head.pending?.intent===read && applied(resolution) && resolution.expires<=Date.now()){
    // A committed query with a lost, expired response needs a fresh query on the next sequence.
    acknowledge(v,e.scope,{...resolution,intent:read},()=>v.remove(read));
    head=v.get<Head>("head/"+e.scope)!;resolution=undefined;
  }
  if(!matches() && !(resolution && applied(resolution)))throw Error("NODE_PROGRESS_CONFLICT");
  if(resolution && resolution.expires<=Date.now()){
    releaseExpired(v,e.scope,resolution.hash,progress.head_sequence,progress.head_hash,()=>v.remove(read));
    resolution=undefined;
  }
  if(!resolution)e={...e,query:randomUUID()};
  const slot=prepare(v,n,e,key,progress.record_version,read,true,original.body);
  const result=await post(n,"/v1/admin/owner:resolve-rotation",v.get<Packet>(read)!.payload);
  validReceipt(result,n,e,key);
  progress=await commandProgress(n,key,next(e));
  if(progress.head_hash!==slot.hash || progress.head_sequence!==String(head.sequence+1))throw Error("NODE_PROGRESS_CONFLICT");
  acknowledge(v,e.scope,slot,()=>v.set(read+"/verified",true));
}
export async function rotateOwner(v:Vault,operation:string){
  token(operation);
  const finished="rotation/result/"+operation, previous=v.get(finished);
  if(previous)return previous;
  const checked=v.get("rotation/active") ? undefined : await checkFormerLocals(v);
  const state=start(v,operation,checked);
  const der=Buffer.from(state.candidate,"base64");
  let key:KeyObject;
  try{key=createPrivateKey({format:"der",type:"pkcs8",key:der});}finally{der.fill(0);}
  const nodes=await Promise.all(state.entries.map(async e=>{
    try{await reconcile(v,state,e,key);return {alias:e.alias,state:"VERIFIED",owner_version:next(e)};}
    catch(error){return {alias:e.alias,state:"UNCONFIRMED",reason:error instanceof Error?error.message:"TRANSPORT_ERROR"};}
  }));
  const complete=nodes.every(n=>n.state==="VERIFIED"),result={operation,state:complete?"COMPLETE":"PENDING",nodes};
  if(complete)v.transaction(()=>{
    if(v.get(finished))return;
    if(v.get<Rotation>("rotation/active")?.operation!==operation)throw Error("OWNER_ROTATION_CONFLICT");
    v.installIdentity(key,Object.fromEntries(state.entries.map(e=>[e.scope,next(e)])));
    v.set(finished,result);v.remove("rotation/active");
  });
  return result;
}
