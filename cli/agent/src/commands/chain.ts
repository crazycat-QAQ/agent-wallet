import { options, signingKey } from "./signed.js";
import { getAddress } from "../ethers.js";
import { NodeRejection } from "./output.js";
import { discoverWallets, type AddressFilter } from "./discovery.js";
import { readConfig, verifySelection, record } from "../state/config.js";
import { RequestJournal } from "../state/requests.js";
import { type Client } from "../walletd/query.js";
import { requireWire, token as wireToken } from "../protocol/wire.js";
import { signedCall } from "../walletd/signed.js";
import { checkRpc, rpc } from "../walletd/status.js";

type Config = Awaited<ReturnType<typeof readConfig>>;
export async function context(opts: Map<string, string>, lookup?: AddressFilter | "source", selectedConfig?: Config) {
  const config = selectedConfig ?? await readConfig(opts.get("--chain"));
  const key = await signingKey(opts);
  const id = opts.get("--address-id") ?? config.chain.defaultAddressId;
  const filter = lookup === "source" ? (id ? {address_id:wireToken(id)} : undefined) : lookup;
  const query = filter && {...filter,wallet_id:opts.get("--wallet") ?? config.expectedWalletId,chain_id:config.chain.chainId};
  let view;
  try {
    view = await discoverWallets(config.socket,key,false,query);
  } catch (error) {
    if (!query || !(error instanceof NodeRejection) || error.walletdCode !== "INVALID_MESSAGE_ENCODING") throw error;
    if (lookup !== "source") throw Error("DISCOVERY_UNSUPPORTED");
    view = await discoverWallets(config.socket,key);
  }
  const wallet = view.wallets[0];
  if (!wallet) throw Error("NO_READABLE_WALLET");
  verifySelection(config.expectedWalletId, wallet.wallet_id);
  verifySelection(opts.get("--wallet"), wallet.wallet_id);
  if (query && wallet.addresses) requireWire(wallet.addresses.every(row => row.chain_id === query.chain_id &&
    (!query.address_id || row.address_id === query.address_id) && (!query.address || row.address === query.address) &&
    (!query.after || row.address_id > query.after)));
  const scope = {
    environment: view.environment,
    instance: view.instance_id,
    wallet: wallet.wallet_id,
    agent: wallet.agent_id,
    credential: BigInt(wallet.credential_version),
  };
  return { config, key, wallet, scope };
}

export function address(value: unknown) {
  if (typeof value !== "string" || !/^0x[0-9a-fA-F]{40}$/.test(value)) throw Error("INVALID_ADDRESS");
  try {
    // Preserve mixed-case checksums until the input has been validated.
    return getAddress(value).toLowerCase();
  } catch {
    throw Error("INVALID_ADDRESS");
  }
}

export async function derive(args: string[]) {
  const opts = options(args, ["--business-key"], ["--wallet", "--chain"]);
  const { key, config, scope } = await context(opts);
  const chain = config.chain.chainId;
  return {
    ...(await signedCall(
      key,
      scope,
      config.socket,
      opts.get("--business-key")!,
      { kind: "address.derive", chain },
      false,
    )),
    chain_id: chain,
  };
}

export async function listAddresses(args: string[]) {
  const opts = options(args, [], ["--address","--address-id","--after","--wallet","--chain"]);
  const selectors = ["--address","--address-id","--after"].filter(k => opts.has(k));
  if (selectors.length > 1) throw Error("USAGE");
  const c = await context(opts, {
    address:opts.has("--address") ? address(opts.get("--address")) : undefined,
    address_id:opts.has("--address-id") ? wireToken(opts.get("--address-id")) : undefined,
    after:opts.has("--after") ? wireToken(opts.get("--after")) : undefined,
  });
  const rows = c.wallet.addresses;
  if (!rows) throw Error("DISCOVERY_UNSUPPORTED");
  return {wallet_id:c.scope.wallet,chain_id:c.config.chain.chainId,addresses:rows,
    next_after:rows.length === 100 ? rows[99].address_id : null};
}

export async function sourceAddress(c: Client,id:string,explicit?:string) {
  if (c.wallet.addresses) {
    const row = c.wallet.addresses.find(r=>r.address_id===id);
    if (!row || explicit && address(explicit)!==row.address) throw Error("ADDRESS_MISMATCH");
    return row.address;
  }
  // Older nodes only provide derivation receipts through the local journal.
  const db = await RequestJournal.open();
  let found;
  try {
    found = address(db.derivedAddress(c.scope,c.config.chain.chainId,id));
  } catch (e) {
    if (!(e instanceof Error && e.message === "ADDRESS_MISMATCH")) throw e;
  } finally {
    db.close();
  }
  if (!found && explicit) found = address(explicit);
  if (!found || explicit && address(explicit) !== found) throw Error("ADDRESS_MISMATCH");
  return found;
}

export async function balance(args: string[]) {
  const opts = options(args, [], ["--address", "--address-id", "--wallet", "--chain", "--token"]);
  const config = await readConfig(opts.get("--chain"));
  let source = opts.get("--address");
  const id = opts.get("--address-id") ?? (source ? undefined : config.chain.defaultAddressId);
  if (id || opts.has("--wallet")) {
    const c = await context(opts,id ? "source" : undefined,config);
    if (id) {
      const resolved = await sourceAddress(c,id);
      if (source && address(source) !== resolved) throw Error("ADDRESS_MISMATCH");
      source = resolved;
    }
  }
  const account = address(source);
  const token = opts.has("--token") ? address(opts.get("--token")) : undefined;
  await checkRpc(config.chain);
  const block = await rpc(config.chain, "eth_getBlockByNumber", ["latest", false]);
  requireWire(
    record(block) &&
      typeof block.hash === "string" &&
      /^0x[0-9a-f]{64}$/i.test(block.hash) &&
      typeof block.number === "string" &&
      /^0x(0|[1-9a-f][0-9a-f]*)$/i.test(block.number),
  );
  const at = { blockHash: block.hash, requireCanonical: true };
  const result = token
    ? await rpc(config.chain, "eth_call", [
        { to: token, data: "0x70a08231" + account.slice(2).padStart(64, "0") },
        at,
      ])
    : await rpc(config.chain, "eth_getBalance", [account, at]);
  requireWire(
    typeof result === "string" && (token ? /^0x[0-9a-f]{64}$/i : /^0x(0|[1-9a-f][0-9a-f]{0,63})$/i).test(result),
  );
  return {
    chain_id: config.chain.chainId,
    address: account,
    address_id: id,
    token,
    block_hash: block.hash,
    block_number: BigInt(block.number).toString(),
    balance: BigInt(result).toString(),
    unit: "base_units",
  };
}
