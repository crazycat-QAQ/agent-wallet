import {encode,fields} from "../protocol/wire.js";
import { verifyProgress, recheckFormerLocals, type FormerLocals } from "../nodes/command-progress.js";
import { createCipheriv,createDecipheriv,createHash,randomBytes,randomUUID,scryptSync } from "node:crypto";
import { closeSync,constants,fsyncSync,fstatSync,linkSync,lstatSync,openSync,readFileSync,unlinkSync,writeFileSync } from "node:fs";
import { dirname,join,resolve } from "node:path";
import cbor from "cbor";
import { readNode,token } from "../nodes/registry.js";

import { changePassword } from "../wallets/password.js";
import { ownerDirectory,Vault } from "./vault.js";

const magic=Buffer.from("wallet-owner/migration/v1\0");
const maxArchiveSize=128*1024*1024;
type Head = {sequence:number;hash:string;pending?:{hash:string;intent:string;body:string;proof:string}};
const digest=(raw:Buffer)=>createHash("sha256").update(raw).digest("hex");
function derive(pass:Buffer,salt:Buffer){return scryptSync(pass,salt,32,{N:131072,r:8,p:1,maxmem:256*1024*1024})}
function publish(stage:string,path:string){
  const fd=openSync(stage,"r");
  try{fsyncSync(fd)}finally{closeSync(fd)}
  linkSync(stage,path);
  const dir=openSync(dirname(path),"r");try{fsyncSync(dir)}finally{closeSync(dir)}
}

export function exportHandover(v:Vault,path:string,pass:Buffer,checked?:FormerLocals){
  path=resolve(path);
  if(lstatSync(path,{throwIfNoEntry:false}))throw Error("MIGRATION_FILE_EXISTS");
  const stage=join(dirname(path),".owner-migration-"+randomUUID());
  let staged=false;
  const snapshot=()=>{
    if(v.get("rotation/active"))throw Error("OWNER_ROTATION_PENDING");
    if(!v.get("handover/stopped"))recheckFormerLocals(v,checked);
    const rows=v.migrationRows();
    try {
      const aliases=rows.map(([name])=>name).filter(name=>name.startsWith("registration/")).map(name=>token(name.slice(13)));
      const registrations=aliases.map(alias=>[alias,JSON.stringify(readNode(v,alias))]);
      const plain=encode(fields(1,rows,registrations),maxArchiveSize-magic.length-44,"MIGRATION_TOO_LARGE");
      const salt=randomBytes(16),iv=randomBytes(12),key=derive(pass,salt);
      try {
        const cipher=createCipheriv("aes-256-gcm",key,iv);cipher.setAAD(magic);
        const ciphertext=Buffer.concat([cipher.update(plain),cipher.final()]);
        return Buffer.concat([magic,salt,iv,cipher.getAuthTag(),ciphertext]);
      } finally {key.fill(0);plain.fill(0)}
    } finally {for(const [,raw] of rows)raw.fill(0)}
  };
  try{
    const fingerprint=v.transaction(()=>{
      const archive=snapshot();
      const fd=openSync(stage,"wx",0o600);
      staged=true;
      try{writeFileSync(fd,archive);fsyncSync(fd)}finally{closeSync(fd)}
      v.set("handover/stopped",true);
      return digest(archive);
    });
    // Publish the archive only after the original controller has stopped.
    publish(stage,path);
    return {state:"EXPORTED",digest:fingerprint};
  }finally{if(staged)unlinkSync(stage)}
}

export function importHandover(path:string,pass:Buffer,localPass:Buffer){
  const fd=openSync(path,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
  let archive:Buffer;
  try{const st=fstatSync(fd);if(!st.isFile() || st.size>maxArchiveSize)throw Error("INVALID_MIGRATION");archive=readFileSync(fd)}finally{closeSync(fd)}
  if(archive.length<=magic.length+44 || !archive.subarray(0,magic.length).equals(magic))throw Error("INVALID_MIGRATION");
  const i=magic.length,key=derive(pass,archive.subarray(i,i+16));
  let plain:Buffer;
  try{
    const cipher=createDecipheriv("aes-256-gcm",key,archive.subarray(i+16,i+28));cipher.setAAD(magic);cipher.setAuthTag(archive.subarray(i+28,i+44));
    const prefix=cipher.update(archive.subarray(i+44));try{cipher.final();plain=Buffer.from(prefix)}finally{prefix.fill(0)}
  }catch{throw Error("INVALID_MIGRATION")}finally{key.fill(0)}
  const dir=ownerDirectory("data"),destination=join(dir,"owner.sqlite"),stage=join(dir,".import-"+randomUUID());
  const fingerprint=digest(archive);
  try{
    if(lstatSync(destination,{throwIfNoEntry:false})){
      const existing=new Vault(localPass,false);
      try{if(existing.get("handover/import")!==fingerprint)throw Error("OWNER_STORE_EXISTS");return {state:"ALREADY_IMPORTED"}}finally{existing.close()}
    }
    const data=cbor.decodeFirstSync(plain,{preferMap:true,preventDuplicateKeys:true,max_depth:8});
    if(!(data instanceof Map) || data.get(1)!==1 || !Array.isArray(data.get(2)) || !Array.isArray(data.get(3)))throw Error("INVALID_MIGRATION");
    const rows=data.get(2) as [string,Buffer][], registrations=data.get(3) as [string,string][];
    const names=new Set<string>();
    for(const [name,value] of rows){
      if(typeof name!=="string" || !Buffer.isBuffer(value) || names.has(name))throw Error("INVALID_MIGRATION");
      names.add(name);
    }
    if(!names.has("identity"))throw Error("INVALID_MIGRATION");
    const aliases=registrations.map(([alias])=>token(alias));
    if(new Set(aliases).size!==aliases.length || aliases.length!==rows.filter(([name])=>name.startsWith("registration/")).length)throw Error("INVALID_MIGRATION");
    const v=new Vault(localPass,true,stage);
    try{
      v.transaction(()=>{
        v.importRows(rows);
        for(const [alias,raw] of registrations){
          if(v.get("registration/"+alias)!==digest(Buffer.from(raw)))throw Error("UNTRUSTED_REGISTRATION");
          v.set("handover/registration/"+alias,Buffer.from(raw).toString("base64"));
        }
        v.set("handover/check",aliases);v.set("handover/import",fingerprint);
      });
    }finally{v.close()}
    const verified=new Vault(localPass,false,stage);
    try{for(const alias of aliases)readNode(verified,alias)}finally{verified.close()}
    publish(stage,destination);return {state:"IMPORTED",nodes:aliases};
  }finally{plain.fill(0);if(lstatSync(stage,{throwIfNoEntry:false}))unlinkSync(stage)}
}

export async function checkHandover(v:Vault){
  const aliases=v.get<string[]>("handover/check");
  if(!aliases)throw Error("NO_IMPORTED_HANDOVER");
  const nodes=await Promise.all(aliases.map(async alias=>{
    try{
      const n=readNode(v,alias),pin=n.pin,scope=pin.environment+"/"+pin.instance_id;
      const head=v.get<Head>("head/"+scope);if(!head)throw Error("NODE_PROGRESS_REQUIRED");
      const out=await verifyProgress(v,n,head);
      const pending=head.pending;
      if(pending?.intent.startsWith("change-password/"+scope+"/")){
        const id=pending.intent.slice(("change-password/"+scope+"/").length);
        const record=v.get<{wallet:string}>(pending.intent);
        if(!record)throw Error("MISSING_PENDING_REQUEST");
        await changePassword(v,"password-status",record.wallet,{node:alias,operation:id});
      }
      return {alias,state:"VERIFIED",sequence:out.head_sequence,hash:out.head_hash};
    }catch(error){
      return {alias,state:"UNCONFIRMED",reason:error instanceof Error && /^[A-Z_]+$/.test(error.message)?error.message:"TRANSPORT_ERROR"};
    }
  }));
  const complete=nodes.every(n=>n.state==="VERIFIED");
  v.transaction(()=>{v.set("handover/results",nodes);v.set("handover/ready",complete)});
  return {state:complete?"READY":"PENDING",nodes};
}
