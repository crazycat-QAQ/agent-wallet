import { binary } from "../walletd/agent-challenge.js";
import { numberWord, verifyPlan } from "./plan.js";
import { decode, encode, fields, requireWire, schema, token, type AgentScope } from "./wire.js";
import { word } from "../commands/intent.js";
import type { RequestJournal, RequestScope } from "../state/requests.js";

export const replacementDomain = "agent-wallet/replacement-prepare/v1";

export function unpackPrepare(body: Buffer) {
  const m = decode(body, 96 * 1024);
  requireWire(m instanceof Map);
  const variant = m.get(1) === replacementDomain ? schema(m, 9) : undefined;
  const input = variant ? variant.get(9) : body;
  requireWire(Buffer.isBuffer(input));
  const intent = variant ? decode(input, 72 * 1024) : m;
  requireWire(intent instanceof Map);
  return { variant, input, chain: schema(intent.get(4), 7).get(2) };
}

export function original(db: RequestJournal, identity: RequestScope, job: string, mode: string) {
  const row = db.payment(identity, undefined, job);
  const stored = row.intent.get(1), from = row.intent.get(2);
  requireWire(row.receipt && Buffer.isBuffer(stored) && typeof from === "string" && row.intent.get(3) === mode);
  const { input } = unpackPrepare(stored);
  const plan = verifyPlan(row.receipt, input, from, mode, identity.environment);
  const raw = decode(binary(row.receipt.plan, 96 * 1024), 96 * 1024);
  requireWire(raw instanceof Map && plan.job === job);
  return { plan, raw, input, from };
}

function bump(value: bigint) {
  return value === 0n ? 1n : (value * 110n + 99n) / 100n;
}

export type CancelGrant = { id: string; hash: Buffer };

export function replacementBody(scope: AgentScope, source: ReturnType<typeof original>, authority: "SPEEDUP" | "CANCEL_OWN" | CancelGrant = "SPEEDUP") {
  const { plan } = source;
  const grant = typeof authority === "object" ? authority : undefined;
  const kind = typeof authority === "object" ? "CANCEL" : authority;
  const intent = decode(source.input, 72 * 1024);
  requireWire(intent instanceof Map);
  // The replacement protocol carries the exact proposed prices under its v1 fee bounds.
  intent.set(2, 1);
  if (grant) {
    token(grant.id);
    requireWire(grant.hash.length === 32 && grant.hash.some(Boolean));
  }
  if (kind !== "SPEEDUP") {
    intent.set(3, "EVM_NATIVE_TRANSFER");
    intent.set(6, plan.tx.get(2));
    intent.set(7, word(0n));
    intent.set(8, null);
    intent.set(9, null);
    if (intent.has(11)) intent.set(11, fields(schema(intent.get(11), 2).get(1), null));
  }
  intent.set(5, fields(kind === "SPEEDUP" ? plan.tx.get(7) : 21000, word(bump(numberWord(plan.tx.get(8)))), word(bump(numberWord(plan.tx.get(9))))));
  return encode(fields(replacementDomain, 1, fields(scope.environment, scope.instance, scope.wallet, plan.job),
    Buffer.from(plan.hash, "hex"), plan.generation, kind, grant?.id ?? "", grant?.hash ?? Buffer.alloc(32), encode(intent)));
}

export function replacementTarget(v: Map<number,unknown>) {
  const ref = schema(v.get(3), 4);
  if (v.get(6) === "CANCEL_OWN") return { source: token(ref.get(4)), suffix: "cancel", action: "transaction.cancel-own" };
  if (v.get(6) === "CANCEL") return { source: token(ref.get(4)), suffix: "cancel", action: "transaction.nonce-repair.prepare" };
  requireWire(v.get(6) === "SPEEDUP");
  return { source: token(ref.get(4)), suffix: "speedup", action: "transaction.speedup" };
}

export function verifyReplacement(reply: Record<string,unknown>, v: Map<number,unknown>, source: ReturnType<typeof original>, mode: string, scope: AgentScope) {
  const input = v.get(9);
  requireWire(Buffer.isBuffer(input));
  const plan = verifyPlan(reply, input, source.from, mode, scope.environment);
  const hash = v.get(8);
  requireWire(Buffer.isBuffer(hash));
  const grant = v.get(6) === "CANCEL" ? { id: token(v.get(7)), hash } : undefined;
  const expected = replacementBody(scope, source, grant ?? (v.get(6) === "CANCEL_OWN" ? "CANCEL_OWN" : "SPEEDUP"));
  requireWire(expected.equals(encode(v)) && plan.job !== source.plan.job && plan.nonce === source.plan.nonce &&
    plan.generation === source.plan.generation);
  const raw = decode(binary(reply.plan, 96 * 1024), 96 * 1024);
  const intent = decode(input, 72 * 1024);
  requireWire(raw instanceof Map && intent instanceof Map && encode(raw.get(4)).equals(encode(source.raw.get(4))) &&
    encode(fields(plan.tx.get(7), plan.tx.get(8), plan.tx.get(9))).equals(encode(intent.get(5))));
  return plan;
}
