import cbor from "cbor";
import { signDomain } from "../identity/session.js";
import { createHash, sign, type KeyObject } from "node:crypto";
import { publicIdentity } from "../identity/envelope.js";

export function requireWire(ok: unknown): asserts ok {
  if (!ok) throw new Error("INVALID_PROTOCOL");
}
export function fields(...values: unknown[]) {
  return new Map(values.map((value, index) => [index + 1, value]));
}
export function encode(value: unknown): Buffer {
  const options = { canonical: true, highWaterMark: 512 * 1024 };
  return cbor.Encoder.encodeOne(value, options);
}
export function decode(raw: Buffer, limit: number): unknown {
  requireWire(raw.length > 0 && raw.length <= limit);
  const value = cbor.decodeFirstSync(raw, { preferMap: true, preventDuplicateKeys: true, max_depth: 16 });
  requireWire(encode(value).equals(raw));
  return value;
}
export function schema(value: unknown, count: number): Map<number, unknown> {
  requireWire(value instanceof Map && value.size === count);
  for (let i = 1; i <= count; i++) requireWire(value.has(i));
  return value;
}
export function bytes(value: unknown, length: number): Buffer {
  requireWire(Buffer.isBuffer(value) && value.length === length);
  return value;
}
export function token(value: unknown, max = 128): string {
  requireWire(typeof value === "string" && value.length <= max && /^[a-z0-9]/i.test(value) && !/[^a-z0-9_.:-]/i.test(value));
  return value;
}
export function uint(value: unknown, min = 1n, max = (1n << 63n) - 1n): bigint {
  requireWire(typeof value === "bigint" || (typeof value === "number" && Number.isSafeInteger(value)));
  const n = BigInt(value);
  requireWire(n >= min && n <= max);
  return n;
}
export function digest(domain: string, raw: Buffer) {
  return createHash("sha256").update(domain, "ascii").update(raw).digest();
}
export type WalletScope = { environment: string; instance: string; wallet: string };
export type AgentScope = WalletScope & { agent: string; credential: bigint };
export type Replay = { message: string; session: string; sequence: bigint; issued: number; expires: number; request: string; idempotency: string };
export const agentDomain = "agent-wallet/agent-request/v1";

export function agentMessage(scope: AgentScope, keyId: Buffer, type: string, hash: Buffer, r: Replay) {
  const resource = fields("wallet", token(scope.instance), token(scope.wallet));
  requireWire(type.length <= 96 && /^([a-z][a-z0-9-]*\.)+v1$/.test(type) && !type.includes("\n"));
  requireWire(bytes(hash, 32).some(Boolean) && bytes(keyId, 32).some(Boolean));
  const header = fields(1, agentDomain, token(scope.environment, 64), resource, "ed25519", keyId, uint(scope.credential), type, hash);
  uint(r.issued, 1n, 253402300799999n);
  uint(r.expires, BigInt(r.issued) + 1n, 253402300799999n);
  const replay = fields(token(r.message), token(r.session), uint(r.sequence), r.issued, r.expires);
  return fields(header, token(scope.agent), replay, fields(token(r.request), token(r.idempotency, 256)));
}
export function signRequest(key: KeyObject, scope: AgentScope, type: string, hash: Buffer, replay: Replay) {
  const message = agentMessage(scope, Buffer.from(publicIdentity(key).key_id, "hex"), type, hash, replay);
  return encode(fields(message, signDomain(key,agentDomain,encode(message))));
}
