import { createHash, X509Certificate } from "node:crypto";
import { closeSync, fstatSync, openSync, readFileSync, writeFileSync } from "node:fs";
import { isAbsolute, join } from "node:path";
import { ownerDirectory, type Vault } from "../state/vault.js";

export function token(s: unknown): string {
  if (typeof s !== "string" || !/^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,127}$/.test(s)) throw Error("INVALID_IDENTIFIER");
  return s;
}
export type Pin = { environment:string; role:"local"|"policy"; instance_id:string; device_id:string; device_public_key:string; device_version:number; recipient_public_key:string; recipient_id:string; recipient_version:number };
export type Registration = {pin:Pin; endpoint:string; ca?:string; certificateSHA256?:string; fingerprint:string};
export function target(alias: string) { return join(ownerDirectory("config"),token(alias)+".json"); }
export function register(v:Vault, alias:string, options:Record<string,string>) {
  const raw = readFileSync(options.pin);
  const fingerprint = createHash("sha256").update(raw).digest("hex");
  if (fingerprint !== options.fingerprint) throw Error("PIN_FINGERPRINT_MISMATCH");
  const p: Pin = JSON.parse(raw.toString());
  if (!["local","policy"].includes(p.role) || p.role !== options.role || p.instance_id !== token(options.instance) ||
      p.environment !== token(options.environment)) throw Error("PIN_SCOPE_MISMATCH");
  const origin=v.get<{environment:string;instance_id:string;node_role:string}>("bootstrap/"+alias);
  if (origin && (origin.environment!==p.environment || origin.instance_id!==p.instance_id || origin.node_role!==p.role)) throw Error("PIN_BOOTSTRAP_MISMATCH");
  token(p.device_id);
  for (const value of [p.device_public_key,p.recipient_public_key]) {
    const key = Buffer.from(value,"base64");
    if (key.length !== 32 || key.toString("base64") !== value) throw Error("INVALID_PIN");
  }
  const digest = createHash("sha256").update("agent-wallet/owner-recipient/x25519/v1\0").update(Buffer.from(p.recipient_public_key,"base64")).digest("hex");
  if (p.recipient_id !== digest || p.device_public_key === p.recipient_public_key ||
      !Number.isSafeInteger(p.device_version) || p.device_version < 1 ||
      !Number.isInteger(p.recipient_version) || p.recipient_version < 1 || p.recipient_version > 0xffffffff) throw Error("INVALID_PIN");
  const endpoint = new URL(options.endpoint);
  if (endpoint.username || endpoint.password || endpoint.search || endpoint.hash ||
      !(endpoint.protocol === "https:" && endpoint.pathname === "/" ||
        endpoint.protocol === "unix:" && !endpoint.host && isAbsolute(endpoint.pathname))) throw Error("INVALID_ENDPOINT");
  const ca = options.ca ? readFileSync(options.ca,"utf8") : undefined;
  if (ca) new X509Certificate(ca);
  const node:Registration = {pin:p,endpoint:endpoint.href,ca,fingerprint};
  const path = target(alias);
  const contents = JSON.stringify(node);
  const registrationDigest = createHash("sha256").update(contents).digest("hex");
  let createdFile: {device:string; inode:string; ctime_ns:string} | undefined;
  try {
    const fd = openSync(path, "wx", 0o600);
    try {
      writeFileSync(fd, contents);
      const stat = fstatSync(fd, {bigint:true});
      createdFile = {device:String(stat.dev), inode:String(stat.ino), ctime_ns:String(stat.ctimeNs)};
    } finally {
      closeSync(fd);
    }
  }
  catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "EEXIST" || readFileSync(path,"utf8") !== contents) throw Error("NODE_REGISTRATION_CONFLICT");
  }
  v.transaction(() => {
    const key = "registration/"+alias;
    if (v.get(key) && v.get(key) !== registrationDigest) throw Error("NODE_REGISTRATION_CONFLICT");
    v.set(key,registrationDigest);
  });
  return {alias,instance_id:p.instance_id,role:p.role,fingerprint,created:createdFile !== undefined,
    registration_sha256:registrationDigest, ...(createdFile && {created_file:createdFile})};
}
const registrationVault = new WeakMap<Registration,Vault>();
const rotationScope = new WeakMap<Registration,string>();

// The old node may still manage other wallets. A saved replacement intent
// fences only this wallet, including retries of previously sealed requests.
export function checkSecretRecipient(node: Registration, wallet: string) {
  const vault=registrationVault.get(node);
  if (!vault || node.pin.role !== "local" || !wallet) return;
  for (const name of vault.namesUnder("recovery/")) {
    const r=vault.get<{wallet:string;oldLocal:string;freeze:{Environment:string}}>(name);
    if (r?.wallet===wallet && r.freeze.Environment===node.pin.environment &&
        readNode(vault,r.oldLocal).pin.instance_id===node.pin.instance_id)
      throw Error("RETIRED_WALLET_NODE");
  }
}

export function sendFromCurrentController(node: Registration, send:()=>void) {
  const vault=registrationVault.get(node);
  if(!vault)return send();
  // Publish to the socket under the same lock that freezes and snapshots the controller.
  vault.transaction(()=>{
    vault.assertCurrentSigner();
    const rotation=vault.get<{operation:string}>("rotation/active");
    if(rotation && rotationScope.get(node)!==rotation.operation)throw Error("OWNER_ROTATION_PENDING");
    send();
  });
}
export function withEndpoint(n:Registration,endpoint:string,ca?:string,certificateSHA256?:string):Registration {
  const result={...n,endpoint,ca,certificateSHA256},v=registrationVault.get(n);
  if(v)registrationVault.set(result,v);
  return result;
}
export function readNode(v:Vault,alias:string,rotationOperation?:string):Registration {
  let raw:Buffer;
  const active=v.get<string>("registration-current/"+token(alias));
  try { raw=active ? Buffer.from(active,"base64") : readFileSync(target(alias)); }
  catch(error) {
    const migrated=v.get<string>("handover/registration/"+token(alias));
    if((error as NodeJS.ErrnoException).code!=="ENOENT" || !migrated) throw error;
    raw=Buffer.from(migrated,"base64");
  }
  if (v.get("registration/"+alias) !== createHash("sha256").update(raw).digest("hex")) throw Error("UNTRUSTED_REGISTRATION");
  const node:Registration = JSON.parse(raw.toString());
  registrationVault.set(node,v);
  if(rotationOperation)rotationScope.set(node,rotationOperation);
  return node;
}
