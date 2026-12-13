import cbor from "cbor";
import { createHash, sign, type KeyObject } from "node:crypto";
import { publicKey,keyId,credentialVersion } from "../state/vault.js";
export function fields(...values:unknown[]) { return new Map(values.map((v,i)=>[i+1,v])); }
// The synchronous encoder stops traversing collections at its high-water mark.
// Reserve one extra byte and reject overflow instead of accepting a partial CBOR document.
export function encode(value:unknown, limit=512*1024, error="OWNER_MESSAGE_TOO_LARGE"):Buffer {
  const options={canonical:true,highWaterMark:limit+1};
  const raw=cbor.Encoder.encodeOne(value,options);
  if(raw.length>limit){raw.fill(0);throw Error(error);}
  return raw;
}
export function hash(domain:string,raw:Buffer) {return createHash("sha256").update(domain).update(raw).digest();}
export const zero = Buffer.alloc(32);
export type Command = {env:string;instance:string;wallet?:string;operation:string;idempotency?:string;
  message?:string;credential?:number|bigint;type:string;digest:Buffer;issued:number;expires:number;sequence:number;previous:Buffer};
export function signCommand(key:KeyObject,c:Command,recovery=false) {
  const domain=recovery?"agent-wallet/recovery-command/v1":"agent-wallet/owner-command/v1";
  const header=fields(1,domain,c.env,fields(c.wallet?"wallet":"instance",c.instance,c.wallet??""),"ed25519",keyId(publicKey(key)),c.credential??BigInt(credentialVersion(key,c.env,c.instance)),c.type,c.digest);
  const message=fields(header,c.message??c.operation,fields(c.operation,c.idempotency??c.operation),c.sequence,c.previous,c.issued,c.expires);
  const digest=hash(domain,encode(message));
  return {proof:encode(fields(message,sign(null,digest,key))).toString("base64"),hash:digest.toString("hex")};
}
