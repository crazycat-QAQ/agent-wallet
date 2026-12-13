import { type AgentEndpoint } from "../state/config.js";
import type { KeyObject } from "node:crypto";
import { discoveryResult } from "../protocol/discovery.js";
import { readConfig, verifySelection } from "../state/config.js";
import { agentPost, obtainChallenge } from "../walletd/agent-challenge.js";
import { NodeRejection } from "./output.js";
import { options, signingKey } from "./signed.js";

export type AddressFilter = {address_id?:string,address?:string,after?:string};

export async function discoverWallets(socket: AgentEndpoint, key: KeyObject, includeLeases = false, addressQuery?: AddressFilter & {wallet_id?:string,chain_id:string}, includeRules = false) {
  try {
    const {challenge, signature} = await obtainChallenge(socket, key, {kind: "wallet.discovery"}, {});
    const value = await agentPost(socket, "/v1/agent/discovery:list", {
      version: 1, key_id: challenge.keyId.toString("hex"), challenge: challenge.nonce.toString("base64"), signature,
      ...(includeRules ? {include_rules:true} : {}),
      ...(addressQuery ? {address_query:addressQuery} : {}),
      ...(includeLeases ? {include_leases: true} : {}),
    }, 256 * 1024);
    return discoveryResult(value, challenge);
  } catch (error) {
    if (error instanceof NodeRejection && error.walletdCode === "NOT_FOUND") throw Error("DISCOVERY_UNSUPPORTED");
    throw error;
  }
}

export async function walletDiscovery(args: string[], show: boolean) {
  const opts = options(args, [], ["--wallet"]);
  const config = await readConfig();
  const key = await signingKey(opts);
  let view;
  try {
    view = await discoverWallets(config.socket, key, show, undefined, show);
  } catch (error) {
    // Older nodes reject the optional field before consuming the challenge.
    if (!show || !(error instanceof NodeRejection) || error.walletdCode !== "INVALID_MESSAGE_ENCODING") throw error;
    try {
      view = await discoverWallets(config.socket,key,true);
    } catch (legacy) {
      if (!(legacy instanceof NodeRejection) || legacy.walletdCode !== "INVALID_MESSAGE_ENCODING") throw legacy;
      view = await discoverWallets(config.socket,key);
    }
  }
  const wallet = view.wallets[0];
  if (!wallet) {
    if (show || opts.has("--wallet") || config.expectedWalletId !== undefined) throw Error("NO_READABLE_WALLET");
    return view;
  }
  verifySelection(config.expectedWalletId, wallet.wallet_id);
  verifySelection(opts.get("--wallet"), wallet.wallet_id);
  if (!show) return view;
  const {wallets: _, ...observation} = view;
  const unknown = {instance_state: "UNKNOWN", wallet_state: "UNKNOWN"};
  const leases = wallet.leases ?? {local: unknown, ...(wallet.mode === "mpc_2of2" ? {policy: unknown} : {})};
  return {...observation, wallet: {...wallet, leases}};
}
