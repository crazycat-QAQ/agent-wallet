import { type AgentEndpoint, connection } from "../state/config.js";
import { createPublicKey, randomUUID, verify, type KeyObject } from "node:crypto";
import { NodeRejection } from "../commands/output.js";
import { publicIdentity } from "../identity/envelope.js";
import { record } from "../state/config.js";
import { RequestJournal, type Packet } from "../state/requests.js";
import { agentDomain, agentMessage, bytes, decode, digest, encode, fields, requireWire, schema, signRequest, token, type AgentScope, type Replay } from "../protocol/wire.js";
import { requestJson } from "./status.js";

type Call = { kind: "wallet.read" } | { kind: "address.derive"; chain: string };
export function businessBody(scope: AgentScope, operation: string, call: Call) {
  token(operation); token(scope.wallet); token(scope.environment,64); token(scope.instance);
  if (call.kind === "wallet.read") {
    const domain = "agent-wallet/local-management-body/v1";
    const zero = Buffer.alloc(32);
    const body = encode(fields(domain,1,call.kind,scope.environment,scope.instance,scope.wallet,operation,"","",0,0,"",Buffer.alloc(33),zero,zero,zero,""));
    return {method:"GET" as const, path:"/v1/wallets", domain, body};
  }
  requireWire(call.kind === "address.derive" && /^[1-9]/.test(call.chain) && !/\D/.test(call.chain) && call.chain.length <= 78 && BigInt(call.chain) < 1n << 256n);
  const domain = "agent-wallet/address-derive-body/v1";
  const body = encode(fields(domain,1,scope.environment,scope.instance,scope.wallet,operation,"eip155",call.chain,"evm/eip1559/v1",1));
  return {method:"POST" as const, path:"/v1/wallets/" + scope.wallet + "/addresses:derive", domain, body};
}
export function signedPacket(key: KeyObject, scope: AgentScope, replay: Replay, call: Call): Packet {
  const {method,path,domain,body} = businessBody(scope,replay.request,call);
  return {method,path,body,proof:signRequest(key,scope,call.kind + ".v1",digest(domain + "\0",body),replay)};
}
export async function sendPacket(socketPath: AgentEndpoint, packet: Packet) {
  const body = packet.body.toString("base64"), proof = packet.proof.toString("base64");
  if (packet.method === "GET") {
    requireWire(packet.path === "/v1/wallets" && body.length <= 12000 && proof.length <= 12000);
    return requestJson({...connection(socketPath),path:packet.path,method:"GET",headers:{"X-Wallet-Body":body,"X-Wallet-Proof":proof}}, "NODE_UNAVAILABLE");
  }
  const data = JSON.stringify({body,proof});
  requireWire(packet.method === "POST" && data.length <= 16384);
  const b = schema(decode(packet.body,4096),10);
  requireWire(b.get(1) === "agent-wallet/address-derive-body/v1" && packet.path === "/v1/wallets/" + token(b.get(5)) + "/addresses:derive");
  return requestJson({...connection(socketPath),path:packet.path,method:"POST",headers:{"Content-Type":"application/json"}}, "NODE_UNAVAILABLE",data);
}

// Only renew a signed derivation of this exact body, wallet and credential.
function freshDerivationProof(key: KeyObject, scope: AgentScope, packet: Packet & { request: string }, domain: string) {
  const signed = schema(decode(packet.proof,65536),2);
  const message = schema(signed.get(1),4);
  requireWire(verify(null,digest(agentDomain,encode(message)),key.type==="public"?key:createPublicKey(key),bytes(signed.get(2),64)));
  const ids = schema(message.get(4),2);
  requireWire(ids.get(1) === packet.request);
  const issued = Date.now();
  // The old sequence may or may not have been consumed. An independent session starts at 1.
  const replay: Replay = {message:randomUUID(),session:randomUUID(),sequence:1n,issued,expires:issued+60_000,
    request:packet.request,idempotency:token(ids.get(2),256)};
  const hash = digest(domain + "\0",packet.body);
  const expected = agentMessage(scope,Buffer.from(publicIdentity(key).key_id,"hex"),"address.derive.v1",hash,replay);
  requireWire(encode(message.get(1)).equals(encode(expected.get(1))) && message.get(2) === scope.agent);
  return signRequest(key,scope,"address.derive.v1",hash,replay);
}

export async function signedCall(key: KeyObject, scope: AgentScope, socket: AgentEndpoint, business: string, call: Call, resume: boolean) {
  const db = await RequestJournal.open();
  try {
    const intent = encode(call.kind === "wallet.read" ? [call.kind] : [call.kind,call.chain]);
    const p = db.stage({...scope,keyId:publicIdentity(key).key_id},business,intent,call.kind,resume ? "resume" : "start",
      replay => signedPacket(key,scope,replay,call));
    const expected = businessBody(scope,p.request,call);
    requireWire(expected.method === p.method && expected.path === p.path && expected.body.equals(p.body));
    let result: unknown;
    try {
      result = await sendPacket(socket,p);
    } catch (error) {
      if (call.kind !== "address.derive" || !(error instanceof NodeRejection) ||
          error.walletdCode !== "AUTHENTICATION_EXPIRED") throw error;
      const proof = db.renewDerivation(p.request,p.proof,() => freshDerivationProof(key,scope,p,expected.domain));
      result = await sendPacket(socket,{...p,proof});
    }
    requireWire(record(result) && result.operation_id === p.request);
    if (call.kind === "wallet.read") {
      requireWire(Array.isArray(result.wallets) && result.wallets.length === 1);
      const w = result.wallets[0];
      requireWire(record(w) && w.wallet_id === scope.wallet && Array.isArray(w.capabilities) &&
        w.capabilities.every(v => typeof v === "string") && typeof w.state === "string" && typeof w.unlocked === "boolean");
      db.acknowledge(p.request,encode(fields(p.request,scope.wallet)));
      return {operation_id:p.request,wallet_id:w.wallet_id,state:w.state,unlocked:w.unlocked,capabilities:w.capabilities};
    }
    requireWire(result.wallet_id === scope.wallet && result.chain_id === call.chain && result.profile_id === "evm/eip1559/v1" &&
      result.rules_version === 1 && typeof result.address === "string" && /^0x[a-fA-F0-9]{40}$/.test(result.address));
    const addressId = token(result.address_id);
    db.acknowledge(p.request,encode(fields(p.request,addressId,result.address)));
    return {operation_id:p.request,wallet_id:scope.wallet,address_id:addressId,address:result.address};
  } finally { db.close(); }
}
