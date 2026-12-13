import { readFileSync } from "node:fs";
import { X509Certificate } from "node:crypto";
import { credentialVersion, keyId, publicKey, type Vault } from "../state/vault.js";
import { readNode, token, withEndpoint, type Registration, type Pin } from "../nodes/registry.js";
import type { InitRequest } from "../nodes/bootstrap.js";
import { post } from "../nodes/transport.js";
import { map } from "../protocol/binding.js";
import { hash, signCommand, zero } from "../protocol/wire.js";
import { check, type Recovery } from "./recovery-pair.js";

type Device={ID:string;InstanceID:string;NodeRole:string;Environment:string;PublicKey:number[];KeyID:number[];CredentialVersion:number};
type Namespace={Server:string;Environment:string;Source:string;Role:string;Wallet:string;KeyRef:string};
export type BackupObject={Namespace:Namespace;Generation:string;Task:string;Package:string};
export type BackupEndpoint={URL:string;CertificateSHA256:string;Service:Device;GrantVersion:number;LocalAlso:boolean};
type BackupTrust = { owner:string; ca:string; profile:string; alternate?:string };

function profileId(endpoint:BackupEndpoint) {
  return hash("walletd/backup/endpoint/v1\0",Buffer.from(JSON.stringify(endpoint))).toString("hex");
}

// An existing pin may be extended only by flipping LocalAlso on the exact same endpoint.
// Old vaults have just one approved profile. Keep it usable for recovery.
export function backupTrust(prior:BackupTrust | undefined, owner:string, ca:string, endpoint:BackupEndpoint):BackupTrust {
  const profile = profileId(endpoint);
  if (!prior) return {owner,ca,profile};
  const other = profileId({...endpoint,LocalAlso:!endpoint.LocalAlso});
  check(prior.owner===owner && prior.ca===ca && (prior.profile===profile || prior.profile===other) &&
    (prior.alternate===undefined || prior.alternate===(prior.profile===profile ? other : profile)), "BACKUP_SERVER_CONFLICT");
  return prior.profile===profile || prior.alternate===profile ? prior : {...prior,alternate:profile};
}

export function backupOrigin(url:string) {
  // The profile hashes the exact address configured on A/B. URL.origin would
  // drop an explicit :443, lowercase DNS names and normalize IPv6 addresses.
  check(typeof url==="string" && /^https:\/\/[^/?#\\@\s]+$/.test(url) && URL.canParse(url),
    "INVALID_BACKUP_ENDPOINT");
  const u=new URL(url);
  check(u.hostname && u.port!=="0" && !url.endsWith(":"),"INVALID_BACKUP_ENDPOINT");
  return url;
}

// S exposes a backup device identity, not the password recipient used by A/B.
// Its trusted Owner URL can differ from the one reachable by the wallet containers.
export async function registerBackup(v:Vault,wallet:string,o:Record<string,string>){
  const source=readNode(v,token(o.node)), p=source.pin;
  if(!o.server || !o.fingerprint) throw Error("USAGE");
  const raw=readFileSync(o.server);
  check(hash("",raw).toString("hex")===o.fingerprint,"PIN_FINGERPRINT_MISMATCH");
  const info=JSON.parse(raw.toString()), s:Device=JSON.parse(info.pin);
  const request=v.get<InitRequest>("bootstrap/"+token(info.side));
  check(request?.node_role==="backup" && s.NodeRole==="backup" && request.instance_id===s.InstanceID &&
    s.Environment===p.environment && request.environment===s.Environment && s.InstanceID!==p.instance_id &&
    Number.isSafeInteger(s.CredentialVersion) && s.CredentialVersion>0,"BACKUP_SERVER_SCOPE_MISMATCH");
  const bytes=(a:number[])=>Array.isArray(a) && a.length===32 && a.every(x=>Number.isInteger(x) && x>=0 && x<=255);
  check(bytes(s.PublicKey) && bytes(s.KeyID) && keyId(Buffer.from(s.PublicKey)).equals(Buffer.from(s.KeyID)) &&
    (s.ID==="" || token(s.ID)===s.ID),"INVALID_BACKUP_IDENTITY");
  const leaf=hash("",new X509Certificate(info.certificate).raw).toString("hex");
  const endpoint:BackupEndpoint={URL:backupOrigin(info.backup),CertificateSHA256:leaf,Service:s,GrantVersion:1,LocalAlso:o["local-copy"]!=="no"};
  const profile=profileId(endpoint);
  const trust={owner:backupOrigin(info.owner),ca:String(info.ca)};
  new X509Certificate(trust.ca);
  const ns={Server:s.InstanceID,Environment:p.environment,Source:p.instance_id,Role:p.role,
    Wallet:token(wallet),KeyRef:token(o["key-ref"] ?? wallet)};
  const slot="backup-server/"+info.side;
  v.transaction(()=>{
    v.assertCurrentSigner();
    const prior=v.get<BackupTrust>(slot);
    const approved=backupTrust(prior,trust.owner,trust.ca,endpoint);
    if(approved!==prior)v.set(slot,approved);
  });
  const grant={Namespace:ns,Device:identity(p),Version:1,Revoked:false};
  const server=withEndpoint(source,trust.owner,trust.ca,leaf);
  const result=await post(server,"/v1/backup/register",{Grant:grant,Proof:backupProof(v,ns,"registration",grant)});
  check(result.Version===grant.Version,"BACKUP_REGISTRATION_FAILED");
  return {state:"BACKUP_REGISTERED",wallet_id:wallet,instance_id:p.instance_id,server:s.InstanceID,profile,local_copy:endpoint.LocalAlso};
}
export function identity(p:Pin):Device{
  const pub=Buffer.from(p.device_public_key,"base64");
  return {ID:p.device_id,InstanceID:p.instance_id,NodeRole:p.role,Environment:p.environment,PublicKey:[...pub],KeyID:[...keyId(pub)],CredentialVersion:p.device_version};
}
export function backupProof(v:Vault,ns:Namespace,kind:string,body:unknown){
  const digest=hash("walletd/backup/"+kind+"/v1\0",Buffer.from(JSON.stringify(body)));
  const type="backup."+(kind==="ticket"?"fetch":"register")+".v1",id=digest.toString("hex"),issued=Date.now(),expires=issued+240000;
  const credential=Number(credentialVersion(v.identity,ns.Environment,ns.Server));
  const signed=signCommand(v.identity,{env:ns.Environment,instance:ns.Server,wallet:ns.Wallet,operation:id,type,digest,
    issued,expires,credential,sequence:1,previous:zero});
  return {Message:{Header:{APIVersion:1,Domain:"agent-wallet/owner-command/v1",Environment:ns.Environment,
    Resource:{Kind:"wallet",InstanceID:ns.Server,WalletID:ns.Wallet},Algorithm:"ed25519",KeyID:[...keyId(publicKey(v.identity))],
    CredentialVersion:credential,BodyType:type,BodyHash:[...digest]},MessageID:id,Request:{RequestID:id,IdempotencyKey:id},
    CommandSequence:1,PreviousCommandHash:[...zero],IssuedAt:issued,Expiry:expires},Signature:[...map(Buffer.from(signed.proof,"base64")).get(2)]};
}
export async function fetchPermit(v:Vault,r:Recovery,a:Registration,old:Registration,caFile:string){
  const item=r.evidence.source,placement=item.manifest?.Package.Placement,ep=item.endpoint;
  check(ep&&placement&&caFile,"BACKUP_SERVER_TRUST_REQUIRED");
  const object=placement.Receipt.Object,ns=object.Namespace,ca=readFileSync(caFile,"utf8");
  check(hash("",new X509Certificate(ca).raw).toString("hex")===ep.CertificateSHA256 && ep.Service.InstanceID===ns.Server &&
    ns.Environment===r.freeze.Environment && ns.Wallet===r.wallet && ns.Role==="local" && ns.Source===old.pin.instance_id &&
    ns.KeyRef===r.freeze.KeyRef && object.Generation===item.config_id && object.Package===item.package_id && object.Task===item.source.Session,
    "BACKUP_SERVER_SCOPE_MISMATCH");
  const trust=v.get<BackupTrust>("backup-server/"+ns.Server);
  if(trust) check(trust.profile===placement.Profile || (trust.alternate!==undefined && trust.alternate===placement.Profile),"BACKUP_SERVER_CONFLICT");
  const server=withEndpoint(a,trust?.owner ?? ep.URL,trust?.ca ?? ca,ep.CertificateSHA256);
  for(const [pin,revoke] of [[old.pin,true],[a.pin,false]] as const){
    const namespace={...ns,Source:pin.instance_id};
    const grant={Namespace:namespace,Device:identity(pin),Version:revoke?placement.Receipt.GrantVersion+1:ep.GrantVersion,Revoked:revoke};
    const slot="recovery-backup-grant/"+r.id+"/"+pin.instance_id;
    const packet=v.transaction(()=>{
      const known=v.get<{Grant:typeof grant;Proof:ReturnType<typeof backupProof>}>(slot);
      if(known){check(JSON.stringify(known.Grant)===JSON.stringify(grant));if(known.Proof.Message.Expiry>Date.now()+1000)return known;}
      const created={Grant:grant,Proof:backupProof(v,namespace,"registration",grant)};v.set(slot,created);return created;
    });
    if(!v.get(slot+"/confirmed")){
      const result=await post(server,"/v1/backup/register",packet);
      check(result.Version===grant.Version);v.set(slot+"/confirmed",true);
    }
  }
  const ticket={Object:object,Recipient:identity(a.pin),Recovery:r.id};
  return {Ticket:ticket,Proof:backupProof(v,ns,"ticket",ticket)};
}
