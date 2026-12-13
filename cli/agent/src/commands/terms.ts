import { options } from "./signed.js";
import { Interface, toQuantity } from "../ethers.js";
import { type Client } from "../walletd/query.js";
import { fields, requireWire, token } from "../protocol/wire.js";
import { sourceAddress } from "./chain.js";
import { addrBytes, calldata, intentBody, word, type Kind } from "./intent.js";

export function units(value: string, decimals: number) {
  requireWire(value.length <= 335 && /^(0|[1-9][0-9]*)([.][0-9]+)?$/.test(value));
  const [whole, part = ""] = value.split(".");
  requireWire(part.length <= decimals);
  const n = BigInt(whole + part.padEnd(decimals, "0"));
  word(n);
  return n;
}
export async function terms(c: Client, kind: Kind, opts: Map<string, string>) {
  const chain = c.wallet.chains.find((x) => x.chain_id === c.config.chain.chainId);
  requireWire(chain);
  const id = token(opts.get("--address-id") ?? c.config.chain.defaultAddressId);
  const from = await sourceAddress(c,id,opts.get("--from"));
  const tokenBytes = kind === "erc20" ? addrBytes(opts.get("--token")!) : null;
  const contract = tokenBytes && "0x" + tokenBytes.toString("hex");
  const asset = contract ? chain.tokens.find((t) => t.contract === contract) : undefined;
  requireWire(kind !== "erc20" || asset);
  const fees = exactFees(opts);
  const amount = units(opts.get("--amount")!, asset?.unit.decimals ?? chain.native_unit.decimals);
  const to = addrBytes(opts.get(kind === "contract" ? "--contract" : "--to")!);
  const data = kind === "contract" ? await calldata(chain.chain_id, "0x" + to.toString("hex"), opts) : null;
  const unit = (u: { decimals: number; version: string }) => fields(u.decimals, BigInt(u.version));
  const scope = fields(
    "eip155",
    chain.chain_id,
    chain.profile_id,
    chain.rules_version,
    c.scope.instance,
    c.scope.wallet,
    id,
  );
  const body = intentBody(
    kind,
    scope,
    fees ? fields(fees.gas, word(fees.cap), word(fees.tip)) : null,
    to,
    amount,
    tokenBytes,
    data,
    chain.fee_contract,
    fields(unit(chain.native_unit), asset ? unit(asset.unit) : null),
    2,
  );
  const recipient = "0x" + to.toString("hex");
  const tx = {
    from, to: asset?.contract ?? recipient,
    data: asset ? transfer.encodeFunctionData("transfer", [recipient, amount]) : "0x" + (data?.toString("hex") ?? ""),
    value: toQuantity(asset ? 0n : amount),
  };
  return { body, from, tx, chain, fees };
}

const transfer = new Interface(["function transfer(address,uint256)"]);
const feeFlags = ["--gas-limit", "--max-fee-per-gas-wei", "--max-priority-fee-per-gas-wei"];
export function paymentOptions(kind: Kind, args: string[], use: "payment" | "dry-run" | "estimate") {
  const required = [kind === "contract" ? "--contract" : "--to", "--amount"];
  if (kind === "erc20") required.push("--token");
  if (use === "payment") required.push("--business-key");
  const optional = ["--wallet", "--chain", "--address-id", "--from"];
  if (kind === "contract") optional.push("--calldata", "--args", "--function");
  if (use === "dry-run") optional.push("--business-key");
  if (use !== "estimate") optional.push(...feeFlags);
  const opts = options(args, required, optional);
  const count = feeFlags.filter(flag => opts.has(flag)).length;
  if (count !== 0 && count !== feeFlags.length) throw Error("GAS_FIELDS_INCOMPLETE");
  return opts;
}
function exactFees(opts: Map<string,string>) {
  if (!opts.has("--gas-limit")) return;
  const gas = units(opts.get("--gas-limit")!, 0);
  const cap = units(opts.get("--max-fee-per-gas-wei")!, 0);
  const tip = units(opts.get("--max-priority-fee-per-gas-wei")!, 0);
  if (gas < 21000n || gas >= 1n << 64n || cap === 0n || tip > cap) throw Error("GAS_FIELDS_INVALID");
  return {gas, cap, tip};
}
