import { concat, encodeRlp, Interface, stripZerosLeft, toBeHex, toQuantity } from "../ethers.js";
import { record, readConfig, type Chain } from "../state/config.js";
import { checkRpc, rpc } from "../walletd/status.js";
import { context } from "./chain.js";
import { options } from "./signed.js";
import { paymentOptions, terms } from "./terms.js";

function quantity(value: unknown, bits = 256) {
  if (typeof value !== "string" || !/^0x(?:0|[1-9a-f][0-9a-f]*)$/i.test(value) || value.length > 2 + bits / 4)
    throw Error("RPC_RESPONSE");
  return BigInt(value);
}

async function market(chain: Chain) {
  await checkRpc(chain);
  const head = await rpc(chain, "eth_getBlockByNumber", ["latest", false]);
  if (!record(head) || typeof head.hash !== "string" || !/^0x[0-9a-f]{64}$/i.test(head.hash)) throw Error("RPC_RESPONSE");
  const block = quantity(head.number, 64);
  const base = quantity(head.baseFeePerGas);
  const tip = quantity(await rpc(chain, "eth_maxPriorityFeePerGas", []));
  const cap = 2n * base + tip;
  if (cap >= 1n << 256n) throw Error("RPC_RESPONSE");
  return {
    chain_id: chain.chainId,
    reference_block: block,
    reference_block_hash: head.hash,
    base_fee_per_gas_wei: base,
    max_fee_per_gas_wei: cap,
    max_priority_fee_per_gas_wei: tip,
  };
}

const oracle = new Interface(["function getL1Fee(bytes) view returns (uint256)", "function getOperatorFee(uint256) view returns (uint256)"]);
async function oracleFee(chain: Chain, block: string, method: string, arg: string | bigint) {
  const data = oracle.encodeFunctionData(method, [arg]);
  const word = await rpc(chain, "eth_call", [{to: "0x420000000000000000000000000000000000000f", data}, block]);
  if (typeof word !== "string" || !/^0x[0-9a-f]{64}$/i.test(word)) throw Error("RPC_RESPONSE");
  return BigInt(word);
}

export async function gas(args: string[]) {
  if (args[0] !== "estimate") {
    const opts = options(args, [], ["--chain"]);
    return market((await readConfig(opts.get("--chain"))).chain);
  }
  const kind = args[1];
  if (kind !== "native" && kind !== "erc20" && kind !== "contract") throw Error("USAGE");
  const opts = paymentOptions(kind, args.slice(2), "estimate");
  const c = await context(opts,"source");
  const input = await terms(c, kind, opts);
  const chain = c.config.chain;
  if (chain.chainId === "8453" && !input.chain.fee_contract.startsWith("additive-")) throw Error("INVALID_PROTOCOL");
  const price = await market(chain);
  const block = toQuantity(price.reference_block);
  const tip = price.max_priority_fee_per_gas_wei;
  const cap = price.max_fee_per_gas_wei;
  const nonce = quantity(await rpc(chain, "eth_getTransactionCount", [input.from, block]), 64);
  const call = {...input.tx, nonce: toQuantity(nonce), maxFeePerGas: toQuantity(cap), maxPriorityFeePerGas: toQuantity(tip)};
  const limit = quantity(await rpc(chain, "eth_estimateGas", [call, block]), 64);
  if (limit < 21000n) throw Error("RPC_RESPONSE");
  const execution = limit * (price.base_fee_per_gas_wei + tip);
  let l1 = 0n;
  let operator = 0n;
  if (input.chain.fee_contract.startsWith("additive-")) {
    const integer = (n: bigint) => stripZerosLeft(toBeHex(n));
    // The L1 oracle prices the unsigned Type-2 envelope with its actual calldata.
    const payload = encodeRlp([
      integer(BigInt(chain.chainId)), integer(nonce), integer(tip), integer(cap),
      integer(limit), call.to, integer(BigInt(call.value)), call.data, [],
    ]);
    const unsigned = concat(["0x02", payload]);
    l1 = await oracleFee(chain, block, "getL1Fee", unsigned);
    operator = await oracleFee(chain, block, "getOperatorFee", limit);
  }
  const head = await rpc(chain, "eth_getBlockByNumber", [block, false]);
  if (!record(head) || head.hash !== price.reference_block_hash) throw Error("RPC_RESPONSE");
  const total = execution + l1 + operator;
  if (total + BigInt(call.value) >= 1n << 256n) throw Error("RPC_RESPONSE");
  return {
    ...price,
    gas_limit: limit,
    fee_quote: {
      estimated: true,
      reference_block: price.reference_block,
      reference_block_hash: price.reference_block_hash,
      execution_fee: execution,
      l1_data_fee: l1,
      operator_fee: operator,
      total_fee: total,
      native_outlay: total + BigInt(call.value),
    },
  };
}
