import { bytes, decode, digest, encode, fields, requireWire, schema, token, uint } from "./wire.js";
import { binary } from "../walletd/agent-challenge.js";
import { record } from "../state/config.js";

const u64 = (1n << 64n) - 1n;
const planDomain = "walletd/evm-transaction-plan/v1";
export const confirmDomain = "agent-wallet/evm-final-plan-confirmation/v1";
export const numberWord = (x: unknown) => BigInt("0x" + bytes(x, 32).toString("hex"));
function same(a: unknown, b: unknown) {
  requireWire(encode(a).equals(encode(b)));
}

export function verifyPlan(reply: unknown, intent: Buffer, from: string, mode: string, environment: string) {
  requireWire(record(reply));
  const job = token(reply.request_id);
  const raw = binary(reply.plan, 96 * 1024),
    confirmation = binary(reply.confirmation_body, 96 * 1024);
  const hash = digest(planDomain + "\0", raw).toString("hex");
  requireWire(reply.plan_hash === undefined || reply.plan_hash === hash);
  const input = decode(intent, 72 * 1024);
  requireWire(input instanceof Map);
  const p = decode(raw, 96 * 1024);
  requireWire(p instanceof Map);
  const explicit = input.has(10);
  const terms = new Map(p);
  terms.delete(11); // Historical plans can carry a quote without the later unit metadata fields.
  schema(terms, explicit ? 10 : 8);
  requireWire(p.get(1) === planDomain && p.get(2) === 1 && p.get(3) === 1 && p.get(5) === input.get(3));
  const binding = schema(p.get(4), 12),
    scope = schema(input.get(4), 7);
  for (let i = 1; i <= 7; i++) same(binding.get(i), scope.get(i));
  token(binding.get(8));
  requireWire(
    binding.get(9) === (mode === "local_hd" ? "local-hd/secp256k1/v1" : "mpc/taurus-cmp/v1") &&
      binding.get(10) === "bip32/secp256k1/v1" &&
      /^m(\/[0-9]+'?)+$/.test(String(binding.get(11))) &&
      bytes(binding.get(12), 32).some(Boolean),
  );
  const tx = schema(p.get(7), 10);
  const version = input.get(2);
  requireWire(version === 1 || version === 2);
  const nonce = uint(tx.get(4), 0n, u64 - 1n),
    gas = uint(tx.get(7), 21000n, u64);
  const fee = numberWord(tx.get(8)),
    tip = numberWord(tx.get(9));
  requireWire(
    tx.get(1) === 2 &&
      "0x" + bytes(tx.get(2), 20).toString("hex") === from &&
      tip <= fee,
  );
  if (input.get(5) !== null || version === 1) {
    const caps = schema(input.get(5), 3);
    if (version === 2) same(caps, fields(tx.get(7), tx.get(8), tx.get(9)));
    else requireWire(gas <= uint(caps.get(1), 1n, u64) && fee <= numberWord(caps.get(2)) && tip <= numberWord(caps.get(3)));
  }
  same(tx.get(10), []);
  const recipient = bytes(input.get(6), 20),
    amount = bytes(input.get(7), 32);
  const isToken = input.get(8) !== null,
    contract = input.get(9) !== null;
  const data = isToken
    ? Buffer.concat([Buffer.from("a9059cbb", "hex"), Buffer.alloc(12), recipient, amount])
    : (input.get(9) ?? Buffer.alloc(0));
  same(tx.get(3), isToken ? input.get(8) : recipient);
  same(tx.get(5), isToken ? Buffer.alloc(32) : amount);
  same(tx.get(6), data);
  same(p.get(6), contract ? "outer_transaction_only" : "transfer");
  same(
    p.get(8),
    fields(
      contract ? "not_applicable" : isToken ? "erc20" : "native",
      input.get(8),
      contract ? null : recipient,
      contract ? null : amount,
    ),
  );
  requireWire(numberWord(tx.get(5)) + gas * fee < 1n << 256n);
  if (explicit) {
    same(p.get(9), input.get(10));
    same(p.get(10), input.get(11));
  } else requireWire(!p.has(9) && !p.has(10));
  const feeContract = input.get(10) ?? "execution/cap/v1";
  let quote;
  if (p.has(11)) {
    const q = p.get(11);
    requireWire(q instanceof Map);
    schema(q, q.has(9) ? 9 : 8);
    const estimateGas = q.has(9) ? uint(q.get(9), 21000n, gas - 1n) : gas;
    const effective = numberWord(q.get(5)),
      l1 = numberWord(q.get(6)),
      operator = numberWord(q.get(7));
    uint(q.get(1), 0n, u64);
    uint(q.get(3));
    token(q.get(4), 16);
    requireWire(typeof q.get(2) === "string" && /^0x[0-9a-f]{64}$/.test(q.get(2)) && effective <= fee);
    if (explicit) same(q.get(8), input.get(11).get(1).get(1));
    if (!feeContract.startsWith("additive-")) requireWire(l1 === 0n && operator === 0n);
    const execution = estimateGas * effective,
      total = execution + l1 + operator + numberWord(tx.get(5));
    requireWire(total < 1n << 256n);
    quote = {
      estimated: true,
      reference_block: String(q.get(1)),
      reference_block_hash: q.get(2),
      total_fee: (execution + l1 + operator).toString(),
      execution_fee: execution.toString(),
      l1_data_fee: l1.toString(),
      operator_fee: operator.toString(),
      native_outlay: total.toString(),
    };
  }
  if (version === 2 || feeContract === "additive-rollup/estimate/v1") requireWire(quote);
  const c = schema(decode(confirmation, 96 * 1024), 9);
  requireWire(
    c.get(1) === confirmDomain &&
      c.get(2) === environment &&
      c.get(3) === scope.get(5) &&
      c.get(4) === scope.get(6) &&
      c.get(5) === job &&
      c.get(8) === 2,
  );
  same(c.get(6), raw);
  const deadline = c.get(9);
  requireWire(
    deadline === null ||
      (typeof deadline === "string" &&
        /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{9}Z$/.test(deadline) &&
        Number.isFinite(Date.parse(deadline))),
  );
  return {
    job,
    intent: {
      kind: contract ? "contract" : isToken ? "erc20" : "native",
      recipient: "0x" + recipient.toString("hex"),
      token: isToken ? "0x" + bytes(input.get(8), 20).toString("hex") : undefined,
      amount_base_units: numberWord(amount).toString(),
      decimals: explicit ? Number(input.get(11).get(isToken ? 2 : 1).get(1)) : undefined,
    },
    hash,
    nonce,
    generation: uint(c.get(7)),
    confirmation,
    deadline,
    tx,
    chain: String(scope.get(2)),
    quote,
  };
}
