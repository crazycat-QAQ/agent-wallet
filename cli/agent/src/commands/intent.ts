import { Fragment, Interface } from "../ethers.js";
import { createHash } from "node:crypto";
import { open } from "node:fs/promises";
import { options } from "./signed.js";
import { parseWire } from "./output.js";
import { RequestJournal } from "../state/requests.js";
import { readConfig, record } from "../state/config.js";
import { checkRpc, rpc } from "../walletd/status.js";
import { encode, fields, requireWire } from "../protocol/wire.js";
import { address } from "./chain.js";

export const operations = {
  native: "EVM_NATIVE_TRANSFER",
  erc20: "EVM_ERC20_TRANSFER",
  contract: "EVM_TRUSTED_CONTRACT_CALL",
} as const;
export type Kind = keyof typeof operations;
export function word(value: bigint) {
  requireWire(value >= 0n && value < 1n << 256n);
  return Buffer.from(value.toString(16).padStart(64, "0"), "hex");
}
export function addrBytes(value: string) {
  return Buffer.from(address(value).slice(2), "hex");
}
const checksum = (s: string) => createHash("sha256").update(s).digest("hex");

export async function importABI(args: string[]) {
  const replace = args.includes("--replace");
  const opts = options(
    args.filter((x) => x !== "--replace"),
    ["--contract", "--file"],
    ["--chain"],
  );
  const { chain } = await readConfig(opts.get("--chain"));
  const contract = address(opts.get("--contract"));
  const f = await open(opts.get("--file")!, "r");
  let contents: string;
  try {
    const stat = await f.stat();
    requireWire(stat.isFile() && stat.size <= 256 * 1024);
    contents = await f.readFile("utf8");
  } finally {
    await f.close();
  }
  const input: unknown = JSON.parse(contents);
  const list = record(input) ? input.abi : input;
  requireWire(Array.isArray(list) && list.length > 0 && list.length <= 2048);
  for (const fragment of list) Fragment.from(fragment);
  const canonical = new Interface(list).formatJson();
  const hash = checksum(canonical);
  const db = await RequestJournal.open();
  try {
    db.storeABI(chain.chainId, contract, canonical, hash, replace);
  } finally {
    db.close();
  }
  return { chain_id: chain.chainId, contract, digest: hash };
}
export async function calldata(chain: string, contract: string, opts: Map<string, string>) {
  let raw = opts.get("--calldata");
  if (raw !== undefined) {
    requireWire(!opts.has("--function") && !opts.has("--args"));
  } else {
    const signature = opts.get("--function");
    requireWire(signature && signature.includes("("));
    const db = await RequestJournal.open();
    try {
      const abi = db.loadABI(chain, address(contract));
      requireWire(abi && typeof abi.contents === "string" && checksum(abi.contents) === abi.digest);
      const iface = new Interface(JSON.parse(abi.contents));
      const fragment = iface.getFunction(signature);
      requireWire(fragment && fragment.format() === signature);
      const params = parseWire(opts.get("--args") ?? "[]");
      requireWire(Array.isArray(params));
      raw = iface.encodeFunctionData(fragment, params);
    } finally {
      db.close();
    }
  }
  requireWire(/^0x(?:[0-9a-fA-F]{2})*$/.test(raw) && raw.length <= 2 + 65536 * 2);
  return Buffer.from(raw.slice(2), "hex");
}
export async function contractRead(args: string[]) {
  const opts = options(
    args,
    ["--contract"],
    ["--chain", "--calldata", "--function", "--args", "--from", "--value-wei"],
  );
  const { chain } = await readConfig(opts.get("--chain"));
  const to = address(opts.get("--contract"));
  const data = await calldata(chain.chainId, to, opts);
  await checkRpc(chain);
  const block = await rpc(chain, "eth_getBlockByNumber", ["latest", false]);
  requireWire(record(block) && typeof block.hash === "string" && /^0x[0-9a-f]{64}$/i.test(block.hash));
  const tx = {
    to,
    data: "0x" + data.toString("hex"),
    from: opts.has("--from") ? address(opts.get("--from")) : undefined,
    value: "0x" + BigInt("0x" + word(BigInt(opts.get("--value-wei") ?? "0")).toString("hex")).toString(16),
  };
  const result = await rpc(chain, "eth_call", [tx, { blockHash: block.hash, requireCanonical: true }]);
  requireWire(typeof result === "string" && /^0x(?:[0-9a-f]{2})*$/i.test(result));
  return { chain_id: chain.chainId, block_hash: block.hash, result };
}
export const intentDomain = "agent-wallet/evm-transaction-intent/v1";
export function intentBody(
  kind: Kind,
  scope: Map<number, unknown>,
  fees: Map<number, unknown> | null,
  to: Buffer,
  amount: bigint,
  token: Buffer | null,
  data: Buffer | null,
  feeContract: string,
  units?: Map<number, unknown>,
  version = 1,
) {
  requireWire(
    to.length === 20 &&
      (kind === "erc20" ? token?.length === 20 : token === null) &&
      (kind === "contract" ? data !== null && data.length <= 65536 : data === null),
  );
  const intent = fields(intentDomain, version, operations[kind], scope, fees, to, word(amount), token, data);
  if (feeContract) {
    requireWire(units);
    intent.set(10, feeContract);
    intent.set(11, units);
  }
  return encode(intent);
}
