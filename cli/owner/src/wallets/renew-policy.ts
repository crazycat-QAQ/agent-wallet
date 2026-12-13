import {createPublicKey,randomUUID,verify} from "node:crypto";
import {type Vault,publicKey,keyId,credentialVersion} from "../state/vault.js";
import {policySignerId} from "../state/policy-signer.js";
import {readNode,token} from "../nodes/registry.js";
import {post} from "../nodes/transport.js";
import {map,binary} from "../protocol/binding.js";
import {encode,fields,hash,zero,signCommand} from "../protocol/wire.js";
import {bindingCommand,reconcileRenewal} from "./binding.js";
const domain="agent-wallet/policy-manifest/v1";
export async function head(v:Vault,alias:string,wallet:string,local:string){
  const n=readNode(v,alias),a=readNode(v,local).pin,id=randomUUID(),now=Date.now(),p=n.pin;
  const raw=encode(fields("agent-wallet/local-management-body/v1",1,"wallet.policy-head",p.environment,p.instance_id,wallet,id,"","",0,0,"",Buffer.alloc(33),zero,zero,zero,""));
  const {proof}=signCommand(v.identity,{env:p.environment,instance:p.instance_id,wallet,operation:id,type:"wallet.policy-head.v1",digest:hash("agent-wallet/local-management-body/v1\0",raw),sequence:1,previous:zero,issued:now,expires:now+60000});
  const r=await post(n,"/v1/admin/wallets/"+wallet+":policy-head",{body:raw.toString("base64"),proof});
  if(r.query_id!==id || r.instance_id!==p.instance_id || r.role!==p.role || r.environment!==a.environment || r.wallet_id!==wallet)throw Error("POLICY_SCOPE_MISMATCH");
  const signed=map(binary(r.signed_manifest,300*1024)),manifest=signed.get(1),digest=hash(domain,encode(manifest));
  const signer=r.signer_public_key===undefined ? publicKey(v.identity) : binary(r.signer_public_key,32);
  if(signer.length!==32 || !policySignerId(v,alias,p,manifest.get(10)).equals(keyId(signer)) ||
    !keyId(signer).equals(manifest.get(11)) || !digest.equals(signed.get(2)) || manifest.get(1)!==domain || manifest.get(2)!==1 ||
    manifest.get(3)!==a.environment||manifest.get(4)!==a.instance_id||manifest.get(5)!==wallet)throw Error("POLICY_HEAD_INVALID");
  const key=createPublicKey({format:"jwk",key:{kty:"OKP",crv:"Ed25519",x:signer.toString("base64url")}});
  if(!verify(null,digest,key,signed.get(3)))throw Error("POLICY_HEAD_INVALID");
  return {manifest,digest:digest.toString("hex")};
}
type Intent={raw:string;from:string;digest:string;previousExpiry:number;expires:number;local:string;policy?:string;wallet:string};
export async function renewPolicy(v:Vault,wallet:string,o:Record<string,string>){
  token(wallet);const local=token(o.local),policy=o.policy?token(o.policy):undefined,authority=policy??local,id=token(o.operation),slot="policy-renew/"+id;
  const expires=Number(o["expires-at"]),pending=v.get<Intent>(slot);
  if(!Number.isSafeInteger(expires)||expires<=0||expires>253402300799999)throw Error("INVALID_POLICY_EXPIRY");
  if(pending && (pending.wallet!==wallet||pending.expires!==expires||pending.local!==local||pending.policy!==policy))throw Error("RENEWAL_CONFLICT");
  const pin=readNode(v,local).pin;
  const source=v.get<{source:string}>("recovered-wallet/"+pin.environment+"/"+pin.instance_id+"/"+wallet)?.source ?? local;
  const current=await head(v,authority,wallet,source);
  let intent=pending;
  if(!intent){
    const m=current.manifest,previousExpiry=Number(m.get(14));
    if(expires<=previousExpiry||expires<=Date.now())throw Error("POLICY_EXTENSION_REQUIRED");
    const pin=readNode(v,local).pin;
    m.set(7,BigInt(m.get(7))+1n);m.set(8,Buffer.from(current.digest,"hex"));m.set(14,expires);
    m.set(10,BigInt(credentialVersion(v.identity,pin.environment,pin.instance_id)));m.set(11,keyId(publicKey(v.identity)));
    const raw=encode(m);intent={wallet,local,policy,expires,previousExpiry,raw:raw.toString("base64"),from:current.digest,digest:hash(domain,raw).toString("hex")};
    v.transaction(()=>{if(v.get(slot))throw Error("CONCURRENT_POLICY_RENEWAL");v.set(slot,intent);});
  }
  if(current.digest!==intent.digest){
    if(current.digest!==intent.from)throw Error("POLICY_HEAD_CHANGED");
    await bindingCommand(v,"apply",id,{...o,wallet},intent.raw);
  } else await reconcileRenewal(v,id,intent.raw,authority);
  const confirmed=await head(v,authority,wallet,source);if(confirmed.digest!==intent.digest)throw Error("POLICY_HEAD_UNCONFIRMED");
  let synchronized=true;
  if(policy){try{synchronized=(await head(v,local,wallet,source)).digest===intent.digest;}catch{synchronized=false;}}
  return {operation:id,state:synchronized?"COMPLETE":"AWAITING_LOCAL_SYNC",wallet,authority,previous_expires_at:intent.previousExpiry,expires_at:expires,policy_version:String(confirmed.manifest.get(7)),manifest_hash:intent.digest};
}
