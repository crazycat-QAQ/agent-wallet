import { context } from "./chain.js";
import { options } from "./signed.js";
import { query, type Client } from "../walletd/query.js";
import { record } from "../state/config.js";
import { requireWire, uint } from "../protocol/wire.js";

export async function quota(args: string[]) {
  const c = await context(options(args, [], ["--wallet"]));
  return readQuota(c);
}

export async function readQuota(c: Client) {
  const result = await query(c, "transaction.quota", "/v1/quota");
  requireWire(record(result) && result.wallet_id === c.scope.wallet && record(result.quota));
  const q = result.quota;
  requireWire(typeof q.as_of === "string" && Number.isFinite(Date.parse(q.as_of)) && Array.isArray(q.chains));
  uint(q.policy_version);
  uint(q.ledger_version, 0n);
  for (const row of q.chains) {
    requireWire(record(row) && typeof row.chain_id === "string" && record(row.tokens_remaining));
    const policy = row.fee_policy;
    requireWire(record(policy) && ["utc_day","rolling_24h"].includes(String(policy.window)) && typeof policy.fee_contract === "string");
    requireWire(typeof policy.max_gas_limit === "string" && /^[1-9][0-9]{0,19}$/.test(policy.max_gas_limit));
    uint(BigInt(policy.max_gas_limit), 1n, (1n << 64n) - 1n);
    for (const amount of [policy.max_fee_per_gas_wei, policy.max_priority_fee_per_gas_wei, policy.budget_per_transaction, policy.budget_per_window, row.native_remaining, row.gas_remaining, ...Object.values(row.tokens_remaining)]) {
      requireWire(
        typeof amount === "string" && /^(0|[1-9][0-9]{0,77})$/.test(amount) && BigInt(amount) < 1n << 256n,
      );
    }
    if (row.outstanding_slots_limit !== undefined) {
      const total=uint(row.outstanding_slots_limit);
      uint(row.outstanding_slots_remaining,0n,total);
    }
    for (const count of [row.transactions_remaining, row.outstanding_slots_remaining, row.rate_remaining])
      uint(count, 0n, (1n << 64n) - 1n);
  }
  return { wallet_id: c.scope.wallet, ...q, chains:q.chains, as_of:q.as_of, ledger_version:q.ledger_version, asset_units:c.wallet.chains.map(({chain_id,native_unit,tokens})=>({chain_id,native_unit,tokens})), amount_unit: "base_units" };
}
