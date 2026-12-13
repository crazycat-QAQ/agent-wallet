#!/usr/bin/env node
import { createRequire } from "node:module";
import { derive, balance, listAddresses } from "./commands/chain.js";
import { replacement } from "./commands/replacement.js";
import { abort } from "./commands/abort.js";
import { gas } from "./commands/gas.js";
import { quota } from "./commands/quota.js";
import { observe } from "./commands/observation.js";
import { payment, continuePayment } from "./commands/payment.js";
import { importABI, contractRead } from "./commands/intent.js";
import { readPassphrase } from "./identity/passphrase.js";
import { callSession } from "./identity/session-io.js";
import { unlockSession,lockSession } from "./identity/session.js";
import { walletDiscovery } from "./commands/discovery.js";
import { handoffBinding } from "./commands/binding.js";
import { localBinding, options, readKnownWallet } from "./commands/signed.js";
import { getIdentity } from "./identity/store.js";
import { failure, success as report, ProfileRequired } from "./commands/output.js";
import { addProfile, inspectProfile, namedProfile, pinProfileKey, profilePaths, profiles } from "./state/profiles.js";
import { appDirectory } from "./state/files.js";
import { readConfig } from "./state/config.js";
import { nodeStatus, checkRpc } from "./walletd/status.js";

const argv = process.argv.slice(2);
const json = argv.includes("--json");
const args = argv.filter(arg => arg !== "--json");
const help = [
  "Usage: wallet-cli [--profile NAME] COMMAND [--json]",
  "Terminal output shows a summary. Use --json for all fields, or pipe --json for compact JSON.",
  "profile list | profile show NAME | profile add NAME [--data-home EXISTING_XDG_DATA_HOME] [--config-home XDG_CONFIG_HOME]",
  "The first name keeps the original identity. With multiple profiles every operation needs --profile NAME.",
  "agent init/public/status/unlock/lock/prove-binding | wallet list/show/read-known | status | config check",
  "agent unlock [--passphrase-fd FD] stays active until agent lock or signer exit, even after closing the terminal",
  "address derive --business-key KEY | address list [--wallet WALLET --chain CHAIN] [--address ADDRESS | --address-id ID | --after ID] | balance --address ADDRESS | quota | abi import | contract read",
  "gas [--chain CHAIN] | gas estimate native/erc20/contract [transaction arguments]",
  "optional exact gas fields: --gas-limit --max-fee-per-gas-wei --max-priority-fee-per-gas-wei (supply all three)",
  "send native/erc20 | contract send (returns plan for review; --auto-confirm to sign and broadcast, --dry-run to simulate)",
  "tx speedup REQUEST_ID --idempotency-key KEY (review the replacement before confirming)",
  "tx cancel REQUEST_ID (stop before signing)",
  "tx cancel REQUEST_ID --on-chain [--grant-id ID --grant-hash HEX] --idempotency-key KEY",
  "tx confirm REQUEST_ID --plan-hash HASH",
  "tx status/list/wait/reconcile/resume/rebroadcast | events",
].join("\n");

async function manageProfiles() {
  if (args[1] === "list" && args.length === 2) {
    report("profile_list", { profiles: (await profiles()).map(p => p.name) }, json);
  } else if (args[1] === "show" && args.length === 3) {
    report("profile_show", await inspectProfile(namedProfile(await profiles(), args[2])), json);
  } else if (args[1] === "add" && args[2]) {
    const opts = options(args.slice(3), [], ["--data-home", "--config-home"]);
    if (opts.has("--passphrase-fd")) throw Error("USAGE");
    report("profile_added", await addProfile(args[2], opts.get("--data-home"), opts.get("--config-home")), json);
  } else throw Error("USAGE");
}

async function selectProfile() {
  const explicit = args[0] === "--profile";
  if (explicit && (!args[1] || args[1].startsWith("-") || args.length < 3)) throw Error("USAGE");
  const name = explicit ? args.splice(0, 2)[1] : undefined;
  if (args.includes("--profile") || args[0] === "profile") throw Error("USAGE");
  const list = await profiles();
  if (!name && list.length > 1) throw new ProfileRequired(list.map(p => p.name));
  const p = name ? namedProfile(list, name) : list[0];
  if (!p) return;
  const registry = appDirectory("data");
  // An operator must still be able to stop the signer if the identity file is lost.
  const selected = args[0] === "agent" && args[1] === "lock" ? profilePaths(p) : await inspectProfile(p);
  // Scoped to this CLI invocation and its signer children. No shared "current profile".
  process.env.XDG_DATA_HOME = selected.data_home;
  process.env.XDG_CONFIG_HOME = selected.config_home;
  return { name: p.name, registry, pinned: p.key_id };
}

async function run() {
  if (args.length === 0 || (args.length === 1 && args[0] === "--help")) {
    if (json) report("help", { usage: help }, true);
    else console.log(help);
    return;
  }
  if (args.length === 1 && args[0] === "--version") {
    const version: string = createRequire(import.meta.url)("../package.json").version;
    if (json) report("version", { cli_version: version }, true);
    else console.log(version);
    return;
  }
  if (args[0] === "profile") return manageProfiles();
  const selection = await selectProfile();
  const profile = selection?.name;
  const success = (stage: string, fields: Record<string, unknown>, asJson: boolean) =>
    report(stage, profile ? { ...fields, profile } : fields, asJson);
  if (args.length === 1 && args[0] === "status") {
    const config = await readConfig();
    success("node_status", await nodeStatus(config.socket), json);
    return;
  }
  if (args[0] === "config" && args[1] === "check" &&
      (args.length === 2 || (args.length === 4 && args[2] === "--chain"))) {
    const config = await readConfig(args[3]);
    await checkRpc(config.chain);
    success("chain_checked", { chain: config.name, chain_id: config.chain.chainId }, json);
    return;
  }
  if (args[0] === "address" && args[1] === "list") {
    success("address_list",await listAddresses(args.slice(2)),json);
    return;
  }
  if (args[0] === "address" && args[1] === "derive") {
    success("address_derived",await derive(args.slice(2)),json);
    return;
  }
  if (args[0] === "abi" && args[1] === "import") {
    success("abi_import",await importABI(args.slice(2)),json);
    return;
  }
  if (args[0] === "contract" && args[1] === "read") {
    success("simulation",await contractRead(args.slice(2)),json);
    return;
  }
  if (args[0]==="send" && (args[1]==="native" || args[1]==="erc20") || args[0]==="contract" && args[1]==="send") {
    const kind = args[0]==="contract"?"contract":args[1] as "native"|"erc20";
    success("transaction",await payment(kind,args.slice(2)),json);
    return;
  }
  if (args[0]==="events" || args[0]==="tx" && ["status","wait","list","reconcile"].includes(args[1])) {
    const cmd=args[0]==="events"?"events":args[1];
    success(cmd,await observe(cmd,args.slice(cmd==="events"?1:2)),json);
    return;
  }
  if (args[0] === "tx" && args[1] === "speedup") {
    success("transaction", await replacement(args.slice(2), false), json);
    return;
  }
  if (args[0] === "tx" && args[1] === "cancel") {
    const tail = args.slice(2);
    const switchAt = tail.indexOf("--on-chain");
    if (switchAt >= 0) {
      if (switchAt % 2 !== 1) throw Error("USAGE");
      tail.splice(switchAt, 1);
      success("transaction", await replacement(tail, true), json);
    } else success("transaction", await abort(tail), json);
    return;
  }
  if (args[0] === "tx" && (args[1] === "confirm" || args[1] === "resume" || args[1] === "rebroadcast")) {
    success("transaction", await continuePayment(args[1], args.slice(2)), json);
    return;
  }
  if(args[0]==="agent" && args[1]==="status" && args.length===2) {
    success("agent_session",await callSession({action:"status"}),json);return;
  }
  if(args[0]==="agent" && args[1]==="unlock") {
    success("agent_unlocked",await unlockSession(args.slice(2)),json);return;
  }
  if(args[0]==="agent" && args[1]==="lock" && args.length===2) {
    success("agent_locked",await lockSession(),json);return;
  }
  if (args[0] === "gas") {
    success(args[1] === "estimate" ? "gas_estimate" : "gas_market", await gas(args.slice(1)), json);
    return;
  }
  if (args[0] === "quota") {
    success("quota",await quota(args.slice(1)),json);
    return;
  }
  if (args[0] === "balance") {
    success("balance",await balance(args.slice(1)),json);
    return;
  }
  if (args[0] === "wallet" && (args[1] === "list" || args[1] === "show")) {
    success(args[1] === "list" ? "wallet_list" : "wallet_show", await walletDiscovery(args.slice(2), args[1] === "show"), json);
    return;
  }
  if (args[0] === "wallet" && args[1] === "read-known") {
    success("known_wallet", await readKnownWallet(args.slice(2)), json);
    return;
  }
  if (args[0] === "agent" && args[1] === "prove-binding") {
    success("binding_proof", await (args.includes("--application") ? handoffBinding : localBinding)(args.slice(2)), json);
    return;
  }
  if (args[0] === "agent" && (args[1] === "init" || args[1] === "public")) {
    let fd: number | undefined;
    if (args.length === 4 && args[2] === "--passphrase-fd" && /^\d+$/.test(args[3])) fd = Number(args[3]);
    else if (args.length !== 2) throw new Error("USAGE");
    const password = await readPassphrase(fd);
    try {
      const identity = await getIdentity(args[1] === "init", password);
      if (selection && !selection.pinned && args[1] === "init") {
        await pinProfileKey(selection.registry, selection.name, identity.key_id);
      }
      success("agent_identity", identity, json);
    } finally {
      password.fill(0);
    }
    return;
  }
  throw new Error("USAGE");
}

try {
  await run();
} catch (error) {
  failure(error, json);
}
