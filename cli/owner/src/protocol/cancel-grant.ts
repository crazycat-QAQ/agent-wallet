import { type Registration } from "../nodes/registry.js";
import { type Binding, binary, parseBinding, map } from "./binding.js";
import { credentialVersion, type Vault } from "../state/vault.js";
import { policySignerId } from "../state/policy-signer.js";
import { encode, fields, hash } from "./wire.js";

export const grantDomain = "agent-wallet/nonce-repair-grant/v1";
export const queryDomain = "agent-wallet/transaction-query-body/v1";
const planDomain = "walletd/evm-transaction-plan/v1";
function check(ok: unknown): asserts ok {
  if (!ok) throw Error("GRANT_PLAN_MISMATCH");
}
function hex(value: unknown, size: number) {
  check(Buffer.isBuffer(value) && value.length === size);
  return value.toString("hex");
}
function integer(value: unknown, min: bigint, max: bigint) {
  if (typeof value !== "string" || !/^(0|[1-9][0-9]{0,77})$/.test(value)) throw Error("INVALID_GRANT_LIMIT");
  const n = BigInt(value);
  if (n < min || n > max) throw Error("INVALID_GRANT_LIMIT");
  return n;
}
const maxWord = (1n << 256n) - 1n;
const word = (s: string) => Buffer.from(BigInt(s).toString(16).padStart(64, "0"), "hex");

export function reviewPlan(
  v: Vault,
  node: Registration,
  b: Binding,
  request: string,
  reply: Record<string, unknown>,
) {
  const { manifest, agent } = parseBinding(v, b, node);
  // Rotation preserves installed policies. Authenticate their original signer
  // without ever signing the historical manifest with today's Owner key.
  if (!policySignerId(v, b.local, node.pin, manifest.get(10)).equals(manifest.get(11)))
    throw Error("BINDING_SCOPE_MISMATCH");
  const raw = binary(reply.plan, 96 * 1024),
    plan = map(raw);
  const digest = hash(planDomain + "\0", raw).toString("hex");
  const scope = plan.get(4),
    tx = plan.get(7),
    now = Date.now();
  const source = reply.source_agent as Record<string, unknown> | undefined;
  const view = reply.transaction as Record<string, unknown> | undefined;
  check(
    view &&
      source &&
      reply.wallet_id === b.wallet &&
      view.request_id === request &&
      view.plan_hash === "0x" + digest &&
      plan.get(1) === planDomain &&
      plan.get(2) === 1 &&
      scope?.get(1) === "eip155" &&
      scope.get(5) === node.pin.instance_id &&
      scope.get(6) === b.wallet &&
      scope.get(8) === manifest.get(6) &&
      tx?.get(1) === 2 &&
      Number.isSafeInteger(view.nonce) &&
      view.nonce === tx.get(4) &&
      Number.isSafeInteger(view.nonce_generation) &&
      Number(view.nonce_generation) > 0,
  );
  if (view.nonce_finalized !== false || view.recovery_required !== false) throw Error("GRANT_SLOT_CLOSED");
  if (view.anchor_request_id && view.anchor_request_id !== request) throw Error("GRANT_ORIGINAL_REQUIRED");
  if (view.quota_state !== "EXPOSURE_LOCKED") throw Error("GRANT_SOURCE_NOT_EXPOSED");
  if (
    reply.source_can_cancel !== true ||
    source.agent_id !== agent.get(1) ||
    source.key_id !== hex(agent.get(3), 32) ||
    String(source.credential_version) !== String(agent.get(4)) ||
    String(source.binding_version) !== String(agent.get(5)) ||
    !Number.isSafeInteger(source.credential_version) ||
    !Number.isSafeInteger(source.binding_version) ||
    agent.get(6) !== "ACTIVE" ||
    !["transaction.nonce-repair.prepare", "transaction.confirm"].every((s) => agent.get(7).includes(s)) ||
    now < manifest.get(13) ||
    now >= manifest.get(14)
  )
    throw Error("GRANT_BINDING_MISMATCH");
  const chain = manifest
    .get(16)
    .get(6)
    .find((c: Map<number, unknown>) => c.get(2) === scope.get(2));
  check(chain && scope.get(3) === chain.get(3) && scope.get(4) === chain.get(4));
  const contract = plan.get(9) ?? "execution/cap/v1",
    unit = chain.get(10);
  check(contract === (chain.get(16) ?? "execution/cap/v1") && contract !== "additive-rollup/cap/v1");
  if (plan.has(10)) check(encode(plan.get(10).get(1)).equals(encode(unit)));
  const details = plan.get(8);
  check(details instanceof Map && Buffer.isBuffer(tx.get(6)));
  return {
    wallet_id: b.wallet,
    request_id: request,
    plan_hash: "0x" + digest,
    chain_id: String(scope.get(2)),
    from: "0x" + hex(tx.get(2), 20),
    to: "0x" + hex(tx.get(3), 20),
    value_wei: BigInt("0x" + hex(tx.get(5), 32)).toString(),
    calldata: "0x" + tx.get(6).toString("hex"),
    asset_kind: details.get(1),
    recipient: details.get(3) == null ? null : "0x" + hex(details.get(3), 20),
    amount_base_units: details.get(4) == null ? null : BigInt("0x" + hex(details.get(4), 32)).toString(),
    original_gas_limit: String(tx.get(7)),
    original_max_fee_per_gas_wei: BigInt("0x" + hex(tx.get(8), 32)).toString(),
    original_max_priority_fee_per_gas_wei: BigInt("0x" + hex(tx.get(9), 32)).toString(),
    kind: String(plan.get(5)),
    nonce: String(view.nonce),
    nonce_generation: Number(view.nonce_generation),
    agent_id: String(agent.get(1)),
    key_id: String(source.key_id),
    credential_version: Number(source.credential_version),
    binding_version: Number(source.binding_version),
    binding_expires_at_ms: Number(manifest.get(14)),
    owner_version: credentialVersion(v.identity, node.pin.environment, node.pin.instance_id),
    fee_contract: String(contract),
    decimals: Number(unit.get(1)),
    unit_version: String(unit.get(2)),
  };
}
export type Reviewed = ReturnType<typeof reviewPlan>;

export function limits(opts: Record<string, string>) {
  const cap = integer(opts["max-fee-per-gas-wei"], 1n, maxWord);
  const tip = integer(opts["max-priority-fee-per-gas-wei"], 0n, cap);
  const total = integer(opts["gas-budget-wei"], 1n, maxWord);
  const count = integer(opts["max-variants"] ?? "1", 1n, 16n);
  const seconds = integer(opts.seconds, 1n, 1800n);
  return {
    max_fee_per_gas_wei: String(cap),
    max_priority_fee_per_gas_wei: String(tip),
    gas_budget_wei: String(total),
    max_variants: Number(count),
    seconds: Number(seconds),
  };
}
export function grantBody(
  node: Registration,
  id: string,
  p: Reviewed,
  l: ReturnType<typeof limits>,
  expires: number,
) {
  return encode(
    fields(
      grantDomain,
      1,
      fields(node.pin.environment, node.pin.instance_id, p.wallet_id, p.request_id),
      id,
      Buffer.from(p.plan_hash.slice(2), "hex"),
      p.nonce_generation,
      "CANCEL",
      fields(21000, word(l.max_fee_per_gas_wei), word(l.max_priority_fee_per_gas_wei)),
      word(l.gas_budget_wei),
      l.max_variants,
      fields(p.decimals, BigInt(p.unit_version)),
      fields(p.agent_id, p.credential_version, p.binding_version, Buffer.from(p.key_id, "hex")),
      expires,
      p.fee_contract,
    ),
  );
}
