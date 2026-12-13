import { readFileSync } from "node:fs";
import { createPublicKey, randomUUID, verify, X509Certificate } from "node:crypto";
import { readNode, token, withEndpoint, type Registration } from "./registry.js";
import { post } from "./transport.js";
import { binary, map } from "../protocol/binding.js";
import { hash, fields, encode, zero, signCommand } from "../protocol/wire.js";
import { credentialVersion, keyId, publicKey, type Vault } from "../state/vault.js";

type Head={sequence:number;hash:string;pending?:{hash:string}};
type Checkpoint={facts:Record<string,string|number>;proof:string;digest:string};
async function attest(v:Vault,n:Registration,wallet:string):Promise<Checkpoint>{
  const p=n.pin, id=randomUUID(),now=Date.now(), type="wallet.endpoint-check";
  const raw=encode(fields("agent-wallet/local-management-body/v1",1,type,p.environment,p.instance_id,wallet,id,"","",0,0,"",
    Buffer.alloc(33),zero,zero,Buffer.from(p.recipient_id,"hex"),""));
  const digest=hash("agent-wallet/local-management-body/v1\0",raw);
  const {proof}=signCommand(v.identity,{env:p.environment,instance:p.instance_id,wallet,operation:id,type:type+".v1",digest,sequence:1,previous:zero,issued:now,expires:now+60000});
  const reply=await post(n,"/v1/admin/wallets/"+wallet+":endpoint-check",{body:raw.toString("base64"),proof});
  const data=binary(reply.facts,8192),facts=JSON.parse(data.toString());
  const signed=map(binary(reply.device_proof,8192)),msg=signed.get(1),replay=msg.get(5);
  const pub=Buffer.from(p.device_public_key,"base64"),owner=keyId(publicKey(v.identity)).toString("hex");
  const domain="agent-wallet/device-envelope/v1",target="owner-"+owner;
  const head=fields(1,domain,p.environment,fields("instance",target,""),"ed25519",keyId(pub),p.device_version,
    type+".receipt.v1",hash("agent-wallet/owner-endpoint/v1\0",data));
  const signature=encode(fields(head,p.instance_id,p.device_id,p.role,fields(id,"endpoint-check",1,replay.get(4),replay.get(5)),fields(id,digest.toString("hex"))));
  if(!signature.equals(encode(msg)) || !verify(null,hash(domain,signature),createPublicKey({format:"jwk",key:{kty:"OKP",crv:"Ed25519",x:pub.toString("base64url")}}),signed.get(2)) ||
    facts.role!==p.role || facts.environment!==p.environment || facts.instance!==p.instance_id || facts.wallet!==wallet ||
    facts.recipient!==p.recipient_id || facts.recipient_version!==p.recipient_version || facts.owner_version!==credentialVersion(v.identity,p.environment,p.instance_id))
    throw Error("ENDPOINT_DEVICE_EVIDENCE_MISMATCH");
  return {facts,proof:String(reply.device_proof),digest:hash("",data).toString("hex")};
}
function checkHead(v:Vault,n:Registration,facts:Checkpoint["facts"]){
  const h=v.get<Head>("head/"+n.pin.environment+"/"+n.pin.instance_id);
  if(!h || !(facts.sequence===String(h.sequence) && facts.command_hash===h.hash ||
    h.pending && facts.sequence===String(h.sequence+1) && facts.command_hash===h.pending.hash))throw Error("NODE_PROGRESS_CONFLICT");
}
export async function nodeEndpoint(v:Vault,action:string,alias:string,o:Record<string,string>){
  const n=readNode(v,alias),wallet=token(o.wallet),slot="endpoint-check/"+alias+"/"+wallet;
  const fingerprint=v.get<string>("registration/"+alias);
  if(o.pin || o.fingerprint){
    const raw=readFileSync(o.pin);
    if(hash("",raw).toString("hex")!==o.fingerprint)throw Error("PIN_FINGERPRINT_MISMATCH");
    const offered=JSON.parse(raw.toString());
    if(Object.entries(n.pin).some(([k,value])=>offered[k]!==value))
      throw Error(n.pin.role==="policy"?"NEW_POLICY_TAKEOVER_UNSUPPORTED":"LOCAL_DEVICE_RECOVERY_REQUIRED");
  }
  if(action==="checkpoint"){
    const current=await attest(v,n,wallet);checkHead(v,n,current.facts);
    v.transaction(()=>{v.assertCurrentSigner();if(v.get("registration/"+alias)!==fingerprint)throw Error("NODE_REGISTRATION_CONFLICT");checkHead(v,n,current.facts);v.set(slot,current);});
    return {state:"CHECKPOINTED",alias,device:n.pin.device_id,...current.facts};
  }
  const endpoint=new URL(o.endpoint);
  if(endpoint.protocol!=="https:" || endpoint.username || endpoint.password || endpoint.pathname!=="/" || endpoint.hash || endpoint.search)throw Error("INVALID_ENDPOINT");
  const ca=o.ca?readFileSync(o.ca,"utf8"):n.ca;
  if(ca)new X509Certificate(ca);
  const next=withEndpoint(n,endpoint.href,ca);
  const previous=v.get<Checkpoint>(slot) ?? await attest(v,n,wallet);
  const current=await attest(v,next,wallet);
  checkHead(v,n,current.facts);
  if(previous.digest!==current.digest)throw Error("WALLET_CHECKPOINT_CHANGED");
  const raw=Buffer.from(JSON.stringify(next)),key="registration/"+alias;
  v.transaction(()=>{
    v.assertCurrentSigner();
    if(v.get(key)!==fingerprint)throw Error("NODE_REGISTRATION_CONFLICT");
    checkHead(v,n,current.facts);
    v.set("registration-current/"+alias,raw.toString("base64"));v.set(key,hash("",raw).toString("hex"));v.set(slot,current);
  });
  return {state:"ENDPOINT_VERIFIED",alias,endpoint:next.endpoint,device:n.pin.device_id,...current.facts};
}
