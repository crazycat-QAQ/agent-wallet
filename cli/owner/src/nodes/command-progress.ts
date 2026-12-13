import { randomUUID, type KeyObject } from "node:crypto";
import { encode, fields, hash, signCommand, zero } from "../protocol/wire.js";
import { readNode, type Registration } from "./registry.js";
import { credentialVersion, type Vault } from "../state/vault.js";
import { post } from "./transport.js";

export async function commandProgress(node: Registration, key: KeyObject, credential: string) {
  const pin = node.pin, id = randomUUID(), issued = Date.now(), type = "owner.command-progress";
  const raw = encode(fields("agent-wallet/local-management-body/v1", 1, type, pin.environment,
    pin.instance_id, "", id, "", "", 0, 0, "", Buffer.alloc(33), zero, zero, zero, ""));
  const { proof } = signCommand(key, { env: pin.environment, instance: pin.instance_id,
    credential: BigInt(credential), operation: id, type: type + ".v1", digest: hash("agent-wallet/local-management-body/v1\0", raw),
    sequence: 1, previous: zero, issued, expires: issued + 60000 });
  const out = await post(node, "/v1/admin/owner:command-progress", {body: raw.toString("base64"), proof});
  if (out.environment !== pin.environment || out.instance_id !== pin.instance_id || out.role !== pin.role ||
      out.query_id !== id || out.owner_version !== credential || typeof out.record_version !== "string" ||
      !/^[1-9][0-9]*$/.test(out.record_version) || typeof out.head_sequence !== "string" ||
      !/^[0-9]+$/.test(out.head_sequence) || typeof out.head_hash !== "string" || !/^[a-f0-9]{64}$/.test(out.head_hash))
    throw Error("NODE_PROGRESS_CONFLICT");
  const observed = typeof out.observed_at_ms==="number" && Number.isSafeInteger(out.observed_at_ms) ? out.observed_at_ms : undefined;
  return {observed_at_ms:observed,owner_version: credential, record_version: out.record_version, head_sequence:out.head_sequence, head_hash:out.head_hash};
}

type Head = {sequence:number;hash:string;pending?:{hash:string}};

export async function verifyProgress(v: Vault, node: Registration, head: Head) {
  const {environment,instance_id}=node.pin;
  const out=await commandProgress(node,v.identity,credentialVersion(v.identity,environment,instance_id));
  const same=out.head_sequence===String(head.sequence) && out.head_hash===head.hash;
  const committed=head.pending && out.head_sequence===String(head.sequence+1) && out.head_hash===head.pending.hash;
  if(!same && !committed)throw Error("NODE_PROGRESS_CONFLICT");
  return out;
}

// Recovery publishes these records atomically with the final Local receipt.
// A freeze alone does not establish that the wallet has changed devices.
function formerLocals(v: Vault) {
  const aliases=new Set(v.namesUnder("recovered-wallet/").map(name=>v.get<{source:string}>(name)!.source));
  return [...aliases].sort().map(alias=>{
    const node=readNode(v,alias), pin=node.pin;
    const head=v.get<Head>("head/"+pin.environment+"/"+pin.instance_id);
    if(pin.role!=="local" || !head)throw Error("REPLACED_LOCAL_UNCONFIRMED");
    return {alias,node,head:{sequence:head.sequence,hash:head.hash,pending:head.pending && {hash:head.pending.hash}}};
  });
}

export type FormerLocals = ReturnType<typeof formerLocals>;

// Verify only previously replaced endpoints before freezing this controller.
// Normal offline handovers still validate all registrations on the new host.
export async function checkFormerLocals(v: Vault): Promise<FormerLocals> {
  const targets=v.transaction(()=>{
    v.assertCurrentSigner();
    return formerLocals(v);
  });
  const results=await Promise.allSettled(targets.map(({node,head})=>verifyProgress(v,node,head)));
  if(results.some(r=>r.status==="rejected"))throw Error("REPLACED_LOCAL_UNCONFIRMED");
  return targets;
}

// Called inside the same write transaction as the stop flag or rotation intent.
export function recheckFormerLocals(v: Vault, checked: FormerLocals = []) {
  v.assertCurrentSigner();
  if(JSON.stringify(checked)!==JSON.stringify(formerLocals(v)))throw Error("REPLACED_LOCAL_UNCONFIRMED");
}
