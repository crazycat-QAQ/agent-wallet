import { readFile } from "node:fs/promises";
import type { RequestOptions } from "node:https";
import { basename, isAbsolute, join } from "node:path";
import { appDirectory, privateDirectory, readPrivateFile } from "./files.js";

export function record(x: unknown): x is Record<string, unknown> {
  return typeof x === "object" && x !== null && !Array.isArray(x);
}

function id(x: unknown): x is string {
  return typeof x === "string" && /^[A-Za-z0-9_.:-]{1,128}$/.test(x);
}

export type Chain = { chainId: string; rpcUrl: URL; defaultAddressId?: string };
export type AgentEndpoint = string | Pick<RequestOptions,"protocol"|"hostname"|"port"|"ca"|"cert"|"key"|"minVersion"|"rejectUnauthorized">;
export function connection(endpoint: AgentEndpoint): RequestOptions {
  return typeof endpoint === "string" ? {socketPath:endpoint} : endpoint;
}
async function agentEndpoint(cfg: Record<string,unknown>): Promise<AgentEndpoint> {
  if (cfg.agentHttps === undefined) {
    const socket = cfg.agentSocket;
  if (typeof socket !== "string" || !isAbsolute(socket) || socket.includes("\0") ||
      basename(socket) === "admin.sock") throw new Error("CONFIG_AGENT_SOCKET");
    return socket;
  }
  const h = cfg.agentHttps;
  if (cfg.agentSocket !== undefined || !record(h) || typeof h.url !== "string") throw Error("CONFIG_AGENT_HTTPS");
  try {
    const url = new URL(h.url);
    if (url.protocol !== "https:" || url.pathname !== "/" || url.search || url.hash || url.username || url.password) throw Error();
    const {caFile,certificateFile,privateKeyFile} = h;
    if (typeof caFile !== "string" || typeof certificateFile !== "string" || typeof privateKeyFile !== "string" ||
        ![caFile,certificateFile,privateKeyFile].every(isAbsolute)) throw Error();
    return {protocol:"https:", hostname:url.hostname.replace(/^\[|\]$/g,""),port:url.port || 443,
      ca:await readFile(caFile),cert:await readFile(certificateFile),key:await readPrivateFile(privateKeyFile,32768),
      minVersion:"TLSv1.3",rejectUnauthorized:true};
  } catch { throw Error("CONFIG_AGENT_HTTPS"); }
}
export async function readConfig(alias?: string) {
  const dir = appDirectory("config");
  let cfg: unknown;
  try {
    await privateDirectory(dir);
    cfg = JSON.parse(await readPrivateFile(join(dir, "config.json"), 65536));
  } catch {
    throw new Error("CONFIG_FILE");
  }
  if (!record(cfg) || cfg.version !== 1) throw new Error("CONFIG_VERSION");
  const socket = await agentEndpoint(cfg);
  if (!record(cfg.defaults) || !id(cfg.defaults.chain) || !record(cfg.chains)) throw new Error("CONFIG_CHAINS");
  if (cfg.expectedWalletId !== undefined && !id(cfg.expectedWalletId)) throw new Error("CONFIG_WALLET");
  const chains = new Map<string, Chain>();
  for (const [name, item] of Object.entries(cfg.chains)) {
    if (!id(name) || !record(item) || typeof item.chainId !== "string" ||
        !/^[1-9][0-9]{0,77}$/.test(item.chainId) || BigInt(item.chainId) >= 2n ** 256n) throw new Error("CONFIG_CHAIN_ID");
    let rpcUrl: URL;
    try {
      if (typeof item.rpcUrl !== "string") throw new Error();
      rpcUrl = new URL(item.rpcUrl);
      if (!["https:", "http:"].includes(rpcUrl.protocol) || rpcUrl.hash) throw new Error();
    } catch { throw new Error("CONFIG_RPC_URL"); }
    if (item.defaultAddressId !== undefined && !id(item.defaultAddressId)) throw new Error("CONFIG_ADDRESS");
    chains.set(name, { chainId: item.chainId, rpcUrl, defaultAddressId: item.defaultAddressId });
  }
  const name = alias ?? cfg.defaults.chain;
  const chain = chains.get(name);
  if (!chains.has(cfg.defaults.chain) || !chain) throw new Error("UNKNOWN_CHAIN");
  return { socket, expectedWalletId: cfg.expectedWalletId, name, chain };
}

export function verifyRequestChain(selected: string, actual: unknown) {
  if (selected !== actual) throw Error("REQUEST_CHAIN_MISMATCH");
}

// The write path supplies an independently verified discovery/address result.
export function verifySelection(expectedWallet: string | undefined, wallet: string, address?: { walletId: string; id: string }, requestedAddress?: string) {
  if (expectedWallet !== undefined && expectedWallet !== wallet) throw new Error("WALLET_MISMATCH");
  if (requestedAddress !== undefined && (!address || address.walletId !== wallet || address.id !== requestedAddress)) {
    throw new Error("ADDRESS_MISMATCH");
  }
}
