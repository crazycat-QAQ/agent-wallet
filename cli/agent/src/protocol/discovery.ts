import { record } from "../state/config.js";
import { type Challenge } from "./challenge.js";
import { agentActions, feeContracts } from "./rules.js";
import { requireWire, token, uint } from "./wire.js";

function object(value: unknown, keys: string[]) {
  requireWire(record(value) && Object.keys(value).length === keys.length && keys.every(k => Object.hasOwn(value,k)));
  return value;
}
function version(v: unknown) {
  requireWire(typeof v === "string" && /^[1-9]/.test(v) && !/\D/.test(v) && v.length <= 19);
  uint(BigInt(v));
  return v;
}
function unit(value: unknown) {
  const u = object(value, ["decimals","version"]);
  requireWire(typeof u.decimals === "number");
  uint(u.decimals,0n,255n);
  return {decimals:u.decimals,version:version(u.version)};
}
function ordered<T>(items: T[], key: (item: T) => string) {
  requireWire(items.every((item,i) => !i || key(items[i-1]) < key(item)));
  return items;
}
function amount(v: unknown) {
  requireWire(typeof v === "string" && /^(0|[1-9][0-9]{0,77})$/.test(v) && BigInt(v) < (1n << 256n));
  return v;
}
function limits(v: unknown) {
  const pair = object(v,["per_transaction","per_window"]);
  return {per_transaction:amount(pair.per_transaction), per_window:amount(pair.per_window)};
}
function contract(v: unknown) {
  requireWire(typeof v === "string" && /^0x[0-9a-f]{40}$/.test(v));
  return v;
}
function spendingRules(value: unknown) {
  const r = object(value,["allow_native_transfer","recipients","denied","trusted","native_amount","fee_policy"]);
  requireWire(typeof r.allow_native_transfer === "boolean" && Array.isArray(r.trusted));
  const list = (v:unknown) => {requireWire(Array.isArray(v)); return ordered(v.map(contract),x=>x);};
  const trusted = r.trusted.map(v => {
    const t = object(v,["contract","methods","accounting"]);
    requireWire(t.methods === "all_methods" && t.accounting === "outer_transaction_only");
    return {contract:contract(t.contract),methods:t.methods,accounting:t.accounting};
  });
  const fee = object(r.fee_policy,["max_gas_limit","max_fee_per_gas_wei","max_priority_fee_per_gas_wei","budget_per_transaction","budget_per_window","fee_contract","window"]);
  requireWire(fee.window === "rolling_24h" || fee.window === "utc_day");
  for (const k of ["max_gas_limit","max_fee_per_gas_wei","max_priority_fee_per_gas_wei","budget_per_transaction","budget_per_window"]) amount(fee[k]);
  return {allow_native_transfer:r.allow_native_transfer,recipients:list(r.recipients),denied:list(r.denied),trusted:ordered(trusted,t=>t.contract),native_amount:limits(r.native_amount),fee_policy:fee};
}
function chain(value: unknown, details: boolean) {
  const c = object(value, ["namespace","chain_id","profile_id","rules_version","fee_contract","native_unit","tokens",...(details ? ["spending_rules"] : [])]);
  const id = c.chain_id;
  requireWire(c.namespace === "eip155" && c.profile_id === "evm/eip1559/v1" && c.rules_version === 1 &&
    typeof id === "string" && /^[1-9]/.test(id) && !/\D/.test(id) && id.length <= 78 && BigInt(id) < 1n << 256n);
  requireWire(typeof c.fee_contract === "string" && (c.fee_contract === "" || feeContracts.includes(c.fee_contract)));
  requireWire(Array.isArray(c.tokens) && c.tokens.length <= 64);
  const tokens = c.tokens.map(value => {
    const t = object(value,["contract","unit",...(details ? ["amount"] : [])]);
    requireWire(typeof t.contract === "string" && t.contract.length === 42 && /^0x[0-9a-f]{40}$/.test(t.contract));
    return {contract:t.contract,unit:unit(t.unit), ...(details ? {amount:limits(t.amount)} : {})};
  });
  return {...(details ? {spending_rules:spendingRules(c.spending_rules)} : {}),namespace:c.namespace,chain_id:id,profile_id:c.profile_id,rules_version:1,fee_contract:c.fee_contract,
    native_unit:unit(c.native_unit),tokens:ordered(tokens,t=>t.contract)};
}
function nodeLease(value: unknown) {
  requireWire(record(value));
  const {instance_state, wallet_state, observed_at_ms, wallet_expires_at_ms, last_verified_at_ms} = value;
  requireWire(typeof instance_state === "string" && ["SEALED", "UNSEALED", "UNKNOWN"].includes(instance_state));
  requireWire(typeof wallet_state === "string" && ["LOCKED", "UNLOCKED", "UNKNOWN"].includes(wallet_state));
  for (const time of [observed_at_ms, wallet_expires_at_ms, last_verified_at_ms]) {
    requireWire(time === undefined || typeof time === "number" && Number.isSafeInteger(time) && time > 0);
  }
  const lifetime=value.instance_lifetime;
  requireWire(lifetime===undefined || lifetime==="until_sealed_or_exit" || lifetime==="lease");
  return {instance_state, wallet_state, observed_at_ms, last_verified_at_ms, wallet_expires_at_ms,
    ...(lifetime ? {instance_lifetime:lifetime,instance_expires_at_ms:value.instance_expires_at_ms}: {})};
}
function wallet(value: unknown) {
  const details = record(value) && Object.hasOwn(value,"policy_validity");
  const withAddresses = record(value) && Object.hasOwn(value,"addresses");
  const withLeases = record(value) && Object.hasOwn(value,"leases");
  const w = object(value,["wallet_id","mode","agent_id","credential_version","binding_version","policy_version","actions","chains",...(withLeases ? ["leases"] : []), ...(withAddresses ? ["addresses"] : []), ...(details ? ["policy_validity"] : [])]);
  requireWire(w.mode === "local_hd" || w.mode === "mpc_2of2");
  requireWire(Array.isArray(w.actions) && w.actions.length <= 16 && w.actions.includes("wallet.read") &&
    w.actions.every(action => agentActions.has(action)));
  requireWire(Array.isArray(w.chains) && w.chains.length <= 8);
  let leases;
  if (withLeases) {
    const mpc = w.mode === "mpc_2of2";
    const sides = object(w.leases,mpc ? ["local","policy"] : ["local"]);
    leases = {local:nodeLease(sides.local), ...(mpc ? {policy:nodeLease(sides.policy)} : {})};
  }
  let addresses;
  if (withAddresses) {
    requireWire(Array.isArray(w.addresses) && w.addresses.length <= 100);
    addresses = ordered(w.addresses.map(item => {
      const row = object(item, ["address_id","address","chain_id"]);
      requireWire(typeof row.address === "string" && /^0x[0-9a-f]{40}$/.test(row.address));
      return {address_id:token(row.address_id),address:row.address,chain_id:token(row.chain_id)};
    }), row => row.address_id);
  }
  let validity;
  if (details) {
    const p = object(w.policy_validity,["not_before_ms","expires_at_ms"]);
    requireWire(typeof p.not_before_ms === "number" && Number.isSafeInteger(p.not_before_ms) &&
      typeof p.expires_at_ms === "number" && Number.isSafeInteger(p.expires_at_ms) && p.not_before_ms < p.expires_at_ms);
    validity = {not_before_ms:p.not_before_ms,expires_at_ms:p.expires_at_ms};
  }
  return {...(validity ? {policy_validity:validity} : {}),...(addresses ? {addresses} : {}),...(leases ? {leases} : {}),wallet_id:token(w.wallet_id),mode:w.mode,agent_id:token(w.agent_id),credential_version:version(w.credential_version),
    binding_version:version(w.binding_version),policy_version:version(w.policy_version),actions:ordered(w.actions,x=>x),
    chains:ordered(w.chains.map(c=>chain(c,details)),c=>c.chain_id)};
}
// The trusted local Socket supplies the response. Bind even an empty view to the original challenge.
export function discoveryResult(value: unknown, c: Challenge) {
  const v = object(value,["version","environment","instance_id","key_id","challenge","observed_at","wallets"]);
  requireWire(v.version === 1 && v.environment === c.environment && v.instance_id === c.instance &&
    v.key_id === c.keyId.toString("hex") && v.challenge === c.nonce.toString("base64"));
  requireWire(typeof v.observed_at === "number" && Number.isSafeInteger(v.observed_at) && v.observed_at >= c.issued && v.observed_at < c.expires);
  requireWire(Array.isArray(v.wallets) && v.wallets.length <= 1);
  return {version:1,environment:c.environment,instance_id:c.instance,observed_at:v.observed_at,wallets:v.wallets.map(wallet)};
}
