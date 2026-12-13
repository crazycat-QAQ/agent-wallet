import { createPublicKey, verify, type KeyObject } from "node:crypto";
import { publicIdentity } from "../identity/envelope.js";
import { agentDomain, agentMessage, bytes, decode, digest, encode, requireWire, schema, signRequest, token, uint, type WalletScope } from "./wire.js";

import { agentActions, validateRules } from "./rules.js";

const session = "policy-agent-binding-v1";
const bodyType = "agent.binding.v1";

function binding(raw: Buffer, target: WalletScope, issued: number, expires: number) {
  const m = schema(decode(raw, 256 * 1024), 16);
  requireWire(m.get(1) === "agent-wallet/policy-manifest/v1" && m.get(2) === 1 && m.get(9) === "ed25519");
  requireWire(m.get(3) === target.environment && m.get(4) === target.instance && m.get(5) === target.wallet);
  token(m.get(6));
  const version = uint(m.get(7));
  requireWire((version === 1n) === !bytes(m.get(8), 32).some(Boolean));
  uint(m.get(10));
  const owner = bytes(m.get(11), 32);
  const agent = schema(m.get(12), 7);
  const pub = bytes(agent.get(2), 32);
  const keyId = digest("agent-wallet/ed25519-key-id/v1\0", pub);
  requireWire(owner.some(Boolean) && !keyId.equals(owner) && keyId.equals(bytes(agent.get(3), 32)));
  uint(agent.get(5));
  const scopes = agent.get(7);
  requireWire(agent.get(6) === "ACTIVE" && Array.isArray(scopes) && scopes.length > 0 && scopes.length <= 16);
  for (const [i, scope] of scopes.entries()) {
    requireWire(agentActions.has(token(scope)));
    requireWire(i === 0 || scopes[i - 1] < scope);
  }
  const start = Number(uint(m.get(13), 1n, 253402300799999n));
  const end = Number(uint(m.get(14), 1n, 253402300799999n));
  requireWire(issued >= start && expires <= end && expires > issued && expires - issued <= 900_000);
  const rules = validateRules(m.get(16));
  requireWire(rules.get(1) === 1 && bytes(m.get(15), 32).equals(digest("agent-wallet/policy-rules/v1", encode(rules))));
  const hash = digest("agent-wallet/policy-manifest/v1", raw);
  const request = hash.toString("hex");
  return { hash, pub, keyId, scope: { ...target, agent: token(agent.get(1)), credential: uint(agent.get(4)) },
    replay: { message: request, request, session, sequence: 1n, issued, expires, idempotency: session } };
}

export function proveBinding(key: KeyObject, raw: Buffer, target: WalletScope, issued: number, expires: number) {
  const b = binding(raw, target, issued, expires);
  requireWire(b.pub.toString("hex") === publicIdentity(key).public_key);
  return signRequest(key, b.scope, bodyType, b.hash, b.replay);
}

export function verifyBinding(raw: Buffer, target: WalletScope, proof: Buffer, now: number) {
  const signed = schema(decode(proof, 65536), 2);
  const message = schema(signed.get(1), 4);
  const replay = schema(message.get(3), 5);
  const issued = Number(uint(replay.get(4))), expires = Number(uint(replay.get(5)));
  requireWire(Number.isSafeInteger(now) && issued <= now && now < expires);
  const b = binding(raw, target, issued, expires);
  const expected = encode(agentMessage(b.scope, b.keyId, bodyType, b.hash, b.replay));
  const key = createPublicKey({ format: "jwk", key: { kty: "OKP", crv: "Ed25519", x: b.pub.toString("base64url") } });
  requireWire(expected.equals(encode(message)) && verify(null, digest(agentDomain, expected), key, bytes(signed.get(2), 64)));
  return { manifest_hash: b.hash.toString("hex"), issued_at: issued, expires_at: expires };
}
