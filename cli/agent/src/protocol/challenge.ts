import { createPublicKey, sign, verify, type KeyObject } from "node:crypto";
import { publicIdentity } from "../identity/envelope.js";
import { signDomain } from "../identity/session.js";
import { bytes, digest, encode, fields, requireWire, token, uint } from "./wire.js";

export type Challenge = { environment: string; instance: string; keyId: Buffer; nonce: Buffer; issued: number; expires: number };
export type Purpose = { kind: "binding.claim"; application: string } | { kind: "wallet.discovery" };
export function challengeInput(c: Challenge, purpose: Purpose, now: number) {
  requireWire(purpose.kind === "binding.claim" || purpose.kind === "wallet.discovery");
  const domain = purpose.kind === "binding.claim" ? "agent-wallet/agent-binding-claim/v1" : "agent-wallet/agent-discovery/v1";
  uint(c.issued,1n,253402300799999n); uint(c.expires,BigInt(c.issued)+1n,253402300799999n);
  requireWire(Number.isSafeInteger(now) && c.issued <= now && now < c.expires && c.expires - c.issued <= 60_000);
  const m = fields(domain,1,purpose.kind,token(c.environment,64),token(c.instance),bytes(c.keyId,32),
    bytes(c.nonce,32),c.issued,c.expires);
  if (purpose.kind === "binding.claim") m.set(10,token(purpose.application));
  const raw = encode(m);
  return {raw,domain, hash:digest(domain,raw)};
}
export function signChallenge(key: KeyObject, c: Challenge, purpose: Purpose, now: number) {
  requireWire(publicIdentity(key).key_id === c.keyId.toString("hex"));
  const {domain,raw}=challengeInput(c,purpose,now);
  return signDomain(key,domain,raw);
}
export function verifyChallenge(pub: Buffer, c: Challenge, purpose: Purpose, signature: Buffer, now: number) {
  requireWire(digest("agent-wallet/ed25519-key-id/v1\0",bytes(pub,32)).equals(c.keyId));
  const key = createPublicKey({format:"jwk",key:{kty:"OKP",crv:"Ed25519",x:pub.toString("base64url")}});
  requireWire(verify(null,challengeInput(c,purpose,now).hash,key,bytes(signature,64)));
}
