import { bytes, requireWire, schema, uint } from "./wire.js";

export const agentActions = new Set(["address.derive", "wallet.read", "events.read", ...[
  "quota", "prepare", "confirm", "read", "wait", "signed-payload", "report-broadcast", "reconcile",
  "speedup", "cancel-own", "nonce-repair.prepare", "cancel",
].map(action => "transaction." + action)]);
export const feeContracts = ["execution/cap/v1", "inclusive-rollup/cap/v1", "additive-rollup/cap/v1", "additive-rollup/estimate/v1"];
function list(value: unknown, limit: number): unknown[] {
  requireWire(Array.isArray(value) && value.length <= limit);
  return value;
}
function amount(value: unknown) {
  return BigInt("0x" + bytes(value, 32).toString("hex"));
}
function limits(value: unknown) {
  const m = schema(value, 2);
  const single = amount(m.get(1));
  requireWire(single <= amount(m.get(2)));
  return single;
}
function metadata(value: unknown) {
  const m = schema(value, 2);
  uint(m.get(1), 0n, 255n);
  uint(m.get(2));
}
function addresses(items: unknown[], address: (item: unknown) => unknown) {
  let previous: Buffer | undefined;
  for (const item of items) {
    const next = bytes(address(item), 20);
    requireWire(!previous || previous.compare(next) < 0);
    previous = next;
  }
}
export function validateRules(value: unknown) {
  const r = schema(value, 6);
  requireWire(r.get(1) === 1 && ["rolling_24h","utc_day"].includes(String(r.get(2))) && typeof r.get(2) === "string" && typeof r.get(4) === "boolean");
  uint(r.get(3), 0n);
  const rate = schema(r.get(5), 2);
  uint(rate.get(1), 1n, 86400n);
  uint(rate.get(2), 0n);
  let previous = "";
  for (const chain of list(r.get(6), 8)) {
    const evm = schema(chain, chain instanceof Map && chain.has(16) ? 16 : 15);
    const id = evm.get(2);
    requireWire(typeof id === "string" && /^[1-9]/.test(id) && !/\D/.test(id) && id.length <= 78 && BigInt(id) < 1n << 256n && previous < id);
    previous = id;
    requireWire(evm.get(1) === "eip155" && evm.get(3) === "evm/eip1559/v1" && evm.get(4) === 1 && typeof evm.get(5) === "boolean");
    if (evm.has(16)) requireWire(typeof evm.get(16) === "string" && feeContracts.includes(evm.get(16) as string));
    addresses(list(evm.get(6), 128), item => item);
    addresses(list(evm.get(7), 128), item => item);
    addresses(list(evm.get(8), 64), item => {
      const token = schema(item, 3);
      metadata(token.get(2)); limits(token.get(3));
      return token.get(1);
    });
    addresses(list(evm.get(9), 64), item => {
      const call = schema(item, 3);
      requireWire(call.get(2) === "all_methods" && call.get(3) === "outer_transaction_only");
      return call.get(1);
    });
    metadata(evm.get(10));
    const native = limits(evm.get(11));
    const fees = schema(evm.get(12), 3);
    const gas = uint(fees.get(1), 1n, (1n << 64n) - 1n);
    const cap = amount(fees.get(2));
    requireWire(amount(fees.get(3)) <= cap && native + gas * cap < 1n << 256n);
    limits(evm.get(13));
    uint(evm.get(14)); uint(evm.get(15));
  }
  return r;
}
