#!/usr/bin/env node
import {ownerSummary} from "./output.js";
import { parseArgs } from "node:util";
import { createRequire } from "node:module";
import { readNewArchivePassphrase, readPassphrase } from "./identity/passphrase.js";
import { Vault, publicKey, keyId } from "./state/vault.js";
import { recoveryKeys } from "./state/recovery-keys.js";
import { registerBackup } from "./wallets/recovery-server.js";
import { bootstrap, initStatus } from "./nodes/bootstrap.js";
import { register } from "./nodes/registry.js";

import { createTask, submit, loadTask } from "./wallets/tasks.js";
import { bindingCommand } from "./wallets/binding.js";
import { compilePolicy } from "./protocol/policy-spec.js";
import { waitInstall } from "./wallets/wait-install.js";
import { localHD } from "./wallets/local-hd.js";
import { exportHandover,importHandover,checkHandover } from "./state/handover.js";
import { checkFormerLocals } from "./nodes/command-progress.js";
import { rotateOwner } from "./state/rotation.js";
import { changePassword } from "./wallets/password.js";
import {renewBinding} from "./wallets/renew-binding.js";
import {renewLease} from "./wallets/renew-lease.js";
import {renewPolicy} from "./wallets/renew-policy.js";
import {renewTask} from "./wallets/renew-task.js";
import {walletUsage} from "./wallets/usage.js";
import {notifications} from "./wallets/notifications.js";
import {backupCheck} from "./wallets/backup-check.js";
import {refresh} from "./wallets/refresh.js";
import { unlockMPC, UnlockRetryError } from "./wallets/mpc-unlock.js";
import { cancelGrant } from "./wallets/cancel-grant.js";
import { nodeEndpoint } from "./nodes/change-endpoint.js";
import { recoveryBinding } from "./wallets/recovery-binding.js";
import { recoveryCancel } from "./wallets/recovery-cancel.js";
import { recoveryReplace } from "./wallets/recovery-replace.js";
import { recoveryPair } from "./wallets/recovery-pair.js";
import { catalogCommand } from "./wallets/recovery-catalog.js";
import { status, ReceiptMismatch } from "./wallets/status.js";

process.umask(0o077);
async function run() {
  const flags = [
    "rpc", "batch", "index",
    "recovery", "source-file", "new-local", "peer-profile",
    "passphrase-fd",
    "instance",
    "environment",
    "role",
    "pin",
    "fingerprint",
    "endpoint",
    "ca",
    "local",
    "policy",
    "key-ref",
    "binding-ttl",
    "seconds",
    "expires-at",
    "node",
    "operation",
    "event","after",
    "destination", "local-copy",
    "backup-operation",
    "spec",
    "previous",
    "request",
    "binding",
    "plan-hash",
    "max-fee-per-gas-wei",
    "max-priority-fee-per-gas-wei",
    "gas-budget-wei",
    "max-variants",
    "task",
    "manifest",
    "wallet",
    "pair",
    "package-hash",
    "wallet-version",
    "creation",
    "verification",
    "migration-fd","archive","archive-fd","server",
    "old-password-fd", "new-password-fd",
    "password-a-fd",
    "password-b-fd",
    "recovery-a",
    "recovery-b",
    "backup-a",
    "backup-b",
  ];
  const { positionals: args, values } = parseArgs({
    allowPositionals: true,
    options: {
      ...Object.fromEntries(flags.map((k) => [k, { type: "string" as const }])),
      "require-cancel-grant": { type: "boolean" },
      "allow-cancel-own": { type: "boolean" },
      "wait-install": { type: "boolean" },
      remember: {type:"boolean"}, once:{type:"boolean"},
      "remember-a": { type: "boolean" },
      "remember-b": { type: "boolean" },
      json: {type:"boolean"},
      version: { type: "boolean" },
      help: { type: "boolean" },
    },
  });
  if (values.version) return createRequire(import.meta.url)("../package.json").version;
  if (values.help || !args.length)
    return [
      "Terminal output shows a summary. Use --json for all fields, or pipe --json for compact JSON.",
      "wallet-owner init",
      "wallet-owner recovery-keys export|check|import --archive FILE [--archive-fd N]",
      "wallet-owner backup register WALLET --node ALIAS --server CONNECTION_JSON --fingerprint SHA256 [--key-ref REF] [--local-copy yes|no]",
      "wallet-owner handover export|import --archive FILE [--migration-fd N]",
      "wallet-owner handover check",
      "wallet-owner owner rotate OPERATION",
      "wallet-owner node init-request|renew-init-request ALIAS --instance ID --role ROLE --environment ENV",
      "wallet-owner node init-status ALIAS",
      "wallet-owner node checkpoint|change-endpoint ALIAS --wallet W1 [--endpoint HTTPS_URL --ca CERT] [--pin FILE --fingerprint SHA256]",
      "wallet-owner node register ALIAS --pin FILE --fingerprint SHA256 --environment ENV --instance ID --role ROLE --endpoint URL [--ca PEM]",
      "wallet-owner mpc create|keygen WALLET --local A --policy B [--task ID] [--remember-a] [--remember-b] [--recovery-a FILE] [--recovery-b FILE] [--backup-a PROFILE] [--backup-b PROFILE]",
      "wallet-owner mpc refresh WALLET --task CREATE_ID [--recovery-a FILE --recovery-b FILE]",
      "wallet-owner mpc refresh-status WALLET SESSION",
      "wallet-owner recovery draft WALLET --recovery ID --operation APPLICATION --manifest FILE",
      "wallet-owner recovery complete WALLET --recovery ID --operation APPLICATION",
      "wallet-owner recovery risks WALLET --recovery ID",
      "wallet-owner recovery cancel-plan WALLET --recovery ID --batch BATCH --spec GROUPS_JSON --gas-budget-wei WEI",
      "wallet-owner recovery cancel-confirm WALLET --recovery ID --batch BATCH --plan-hash SHA256",
      "wallet-owner recovery cancel-send|cancel-reconcile WALLET --recovery ID --batch BATCH --index N [--rpc URL]",
      "wallet-owner recovery replace|replace-status WALLET --recovery ID [--source-file PACKET | --ca S_CERT_PEM] [--password-a-fd N --password-b-fd N]",
      "wallet-owner recovery unlock WALLET --recovery ID --node ALIAS --operation ID [--seconds N]",
      "wallet-owner recovery freeze WALLET --task CREATE_ID --recovery ID --new-local ALIAS [--source-file PACKET]",
      "wallet-owner recovery pair WALLET --recovery ID --peer-profile PROFILE [--operation ATTEMPT] [--seconds TTL]",
      "wallet-owner recovery catalog|source WALLET --task CREATE_ID [--source-file ENCRYPTED_PACKET]",
      "wallet-owner recovery status WALLET --node ALIAS [--recovery ID [--operation ID]]",
      "wallet-owner mpc bind WALLET --local A --policy B [--task ID]",
      "wallet-owner wallet verify-backup WALLET --operation ID --wallet-version N (--task CREATE_ID [--node ALIAS] | --node ALIAS --backup-operation ID)",
      "wallet-owner wallet backup-health WALLET --wallet-version N (--task CREATE_ID [--node ALIAS] | --node ALIAS --backup-operation ID) [--operation ID]",
      "wallet-owner wallet backup-status WALLET --operation ID (--task CREATE_ID [--node ALIAS] | --node ALIAS)",
      "wallet-owner wallet change-password|password-status WALLET --node A --operation ID [--remember|--once] [--old-password-fd N --new-password-fd N]",
      "wallet-owner wallet renew-binding WALLET --task CREATE_ID --operation ID --expires-at UNIX_MS",
      "wallet-owner wallet renew-lease WALLET --node ALIAS --operation ID [--wallet-version N | --task CREATE_ID] [--seconds N]",
      "wallet-owner wallet unlock WALLET --node ALIAS [--operation ID] [--seconds N] [--task CREATE_ID]",
      "wallet-owner local create|show|backup|verify|unlock|status OPERATION --local A [--wallet WALLET] [--wallet-version VERSION]",
      "wallet-owner policy renew WALLET --local A [--policy B] --operation ID --expires-at UNIX_MS",
      "wallet-owner policy compile WALLET --local A --spec POLICY.json --manifest FILE [--previous FILE] [--require-cancel-grant | --allow-cancel-own]",
      "wallet-owner policy apply APPLICATION --local A --wallet WALLET --manifest FILE [--policy B [--pair ID]]",
      "wallet-owner binding draft APPLICATION --wallet WALLET --local A --manifest FILE [--policy B [--pair ID]] [--wait-install]",
      "wallet-owner binding draft|read|prepare|install|status|retry-proof APPLICATION",
      "wallet-owner grant inspect GRANT --local A --wallet WALLET --request REQUEST --binding APPLICATION",
      "wallet-owner grant cancel GRANT --plan-hash HASH --max-fee-per-gas-wei N --max-priority-fee-per-gas-wei N --gas-budget-wei N --seconds N [--max-variants N]",
      "wallet-owner grant status GRANT",
      "wallet-owner wallet usage [WALLET] [--node AUTHORITY] [--after REQUEST_ID]",
      "wallet-owner wallet notifications WALLET --task CREATE_ID [--node SOURCE --event ID]",
      "wallet-owner task submit|status|events|renew|reauthorize ID",
    ].join("\n");
  if (values["allow-cancel-own"] || values["require-cancel-grant"]) {
    if (args.length !== 3 || args[0] !== "policy" || args[1] !== "compile" ||
        (values["allow-cancel-own"] && values["require-cancel-grant"])) throw Error("USAGE");
  }
  if (values["wait-install"] && (args.length !== 3 || args[0] !== "binding" || args[1] !== "draft"))
    throw Error("USAGE");
  const options = values as Record<string, string>;
  if (options["local-copy"] !== undefined &&
      (args.length !== 3 || args[0] !== "backup" || args[1] !== "register" || !["yes", "no"].includes(options["local-copy"])))
    throw Error("USAGE");
  if ((values.remember || values.once || options["old-password-fd"] !== undefined || options["new-password-fd"] !== undefined) && (args[0] !== "wallet" || args[1] !== "change-password" || values.remember && values.once)) throw Error("USAGE");
  const pass = await readPassphrase(
    options["passphrase-fd"] === undefined ? undefined : Number(options["passphrase-fd"]),
  );
  const init = args.length === 1 && args[0] === "init";
  let v: Vault | undefined;
  try {
    const handover=args.length===2 && args[0]==="handover";
    if(handover && args[1]==="import"){
      if(!options.archive)throw Error("USAGE");
      const migration=await readPassphrase(options["migration-fd"]===undefined?undefined:Number(options["migration-fd"]),"Migration passphrase: ");
      try{return importHandover(options.archive,migration,pass)}finally{migration.fill(0)}
    }
    v = new Vault(pass, init);
    if(v.get("rotation/active") && !(args.length===3 && args[0]==="owner" && args[1]==="rotate"))throw Error("OWNER_ROTATION_PENDING");
    if(handover && args[1]==="export"){
      if(!options.archive)throw Error("USAGE");
      const migration=await readPassphrase(options["migration-fd"]===undefined?undefined:Number(options["migration-fd"]),"Migration passphrase: ");
      try{
        const checked=v.get("handover/stopped") ? undefined : await checkFormerLocals(v);
        return exportHandover(v,options.archive,migration,checked);
      }finally{migration.fill(0)}
    }
    if(v.get("handover/stopped"))throw Error("OLD_OWNER_STOPPED");
    if(args.length===2 && args[0]==="recovery-keys"){
      if (!options.archive || !["export","import","check"].includes(args[1])) throw Error("USAGE");
      const fd = options["archive-fd"] === undefined ? undefined : Number(options["archive-fd"]);
      const backup = args[1] === "export"
        ? await readNewArchivePassphrase(pass, fd)
        : await readPassphrase(fd, "Recovery archive passphrase: ");
      try { return recoveryKeys(v,args[1],options.archive,backup); }
      finally { backup.fill(0); }
    }
    if(handover && args[1]==="check")return await checkHandover(v);
    if(v.get("handover/import") && !v.get("handover/ready"))throw Error("HANDOVER_CHECK_REQUIRED");
    if(args.length===3 && args[0]==="backup" && args[1]==="register")return await registerBackup(v,args[2],options);
    if(args.length===3 && args[0]==="owner" && args[1]==="rotate")return await rotateOwner(v,args[2]);
    if (init) {
      const raw = publicKey(v.identity);
      return { public_key: raw.toString("hex"), key_id: keyId(raw).toString("hex") };
    }
    if (args.length === 3 && args[0] === "node" && args[1] === "init-status")return initStatus(v,args[2]);
    if (args.length === 3 && args[0] === "node" && ["init-request","renew-init-request"].includes(args[1]))
      return bootstrap(v, args[2], options, args[1]==="renew-init-request");
    if (args.length===3 && args[0]==="node" && ["checkpoint","change-endpoint"].includes(args[1]))return await nodeEndpoint(v,args[1],args[2],options);
    if (args.length === 3 && args[0] === "node" && args[1] === "register")
      return register(v, args[2], options);
    if (args.length === 3 && args[0] === "recovery" && ["draft","complete"].includes(args[1])) return await recoveryBinding(v,args[1],args[2],options);
    if (args.length === 3 && args[0] === "recovery" && ["risks","cancel-plan","cancel-confirm","cancel-send","cancel-reconcile"].includes(args[1])) return await recoveryCancel(v,args[1],args[2],options);
    if (args.length === 3 && args[0] === "recovery" && ["replace","replace-status","unlock"].includes(args[1])) return await recoveryReplace(v,args[1],args[2],options);
    if (args.length === 3 && args[0] === "recovery" && ["freeze","pair"].includes(args[1])) return await recoveryPair(v,args[1],args[2],options);
    if (args.length === 3 && args[0] === "recovery" && ["catalog","source","status"].includes(args[1])) return await catalogCommand(v,args[1],args[2],options);
    if (args.length === 3 && args[0] === "grant") return await cancelGrant(v, args[1], args[2], options);
    if (args.length === 3 && args[0] === "local") return await localHD(v, args[1], args[2], options);
    if(args.length===3 && args[0]==="wallet" && args[1]==="renew-binding")return await renewBinding(v,args[2],options);
    if(args.length===3 && args[0]==="wallet" && args[1]==="renew-lease")return await renewLease(v,args[2],options);
    if ((args.length===2 || args.length===3) && args[0]==="wallet" && args[1]==="usage")return await walletUsage(v,args[2],options);
    if(args.length===3 && args[0]==="wallet" && args[1]==="notifications")return await notifications(v,args[2],options);
    if(args.length===3 && args[0]==="wallet" && ["verify-backup","backup-status","backup-health"].includes(args[1]))return await backupCheck(v,args[1],args[2],options);
    if (args.length === 3 && args[0] === "wallet" && ["change-password","password-status"].includes(args[1])) return await changePassword(v,args[1],args[2],options);
    if (args.length === 3 && args[0] === "wallet" && args[1] === "unlock")
      return await unlockMPC(v, args[2], options);
    if (args.length === 3 && args[0] === "policy") {
      if(args[1]==="renew")return await renewPolicy(v,args[2],options);
      if (args[1] === "compile") return compilePolicy(v, args[2], options);
      if (args[1] === "apply") return await bindingCommand(v, "apply", args[2], options);
      throw Error("USAGE");
    }
    if (args.length === 3 && args[0] === "binding") {
      if (args[1] === "apply") throw Error("USAGE");
      const result = await bindingCommand(v, args[1], args[2], options);
      return values["wait-install"] ? await waitInstall(v, args[2], options) : result;
    }
    if(args[0]==="mpc" && ((args[1]==="refresh" && args.length===3)||(args[1]==="refresh-status" && args.length===4)))return await refresh(v,args[1],args[2],options,args[3]);
    if (args.length === 3 && args[0] === "mpc") {
      const kinds = { create: "WALLET_CREATE", bind: "WALLET_BIND", keygen: "KEYGEN" } as const;
      if (Object.hasOwn(kinds, args[1]))
        return await createTask(v, kinds[args[1] as keyof typeof kinds], args[2], options);
    }
    if (args.length === 3 && args[0] === "task") {
      const task = loadTask(v, args[2]);
      if(args[1]==="renew"||args[1]==="reauthorize")return await renewTask(v,task,args[1]);
      if (args[1] === "submit") return await submit(v, task);
      if (args[1] === "events" || args[1] === "status") return await status(v, task, args[1] === "events");
    }
    throw Error("USAGE");
  } finally {
    pass.fill(0);
    v?.close();
  }
}
function writeJSON(value:unknown) {
  console.log(JSON.stringify(value,null,process.stdout.isTTY ? 2 : undefined));
}

try {
  const result = await run();
  if (
    result &&
    typeof result === "object" &&
    "nodes" in result &&
    result.nodes.some((n: { phase: unknown }) => n.phase === "UNCONFIRMED" || (n as {state?: string}).state==="UNCONFIRMED")
  )
    process.exitCode = 2;
  const json=process.argv.includes("--json");
  if(json)writeJSON(result);
  else if(typeof result==="string")console.log(result);
  else console.log((process.stdout.isTTY && ownerSummary(result)) || JSON.stringify(result));
} catch (error) {
  const code =
    error instanceof Error && /^[A-Z][A-Z_]{2,64}$/.test(error.message)
      ? error.message
      : "OWNER_OPERATION_FAILED";
  const differences=error instanceof ReceiptMismatch ? error.differences : undefined;
  const retry = error instanceof UnlockRetryError
    ? {pending_seconds:error.seconds,original_expires_at:error.expires} : undefined;
  if(process.argv.includes("--json")) writeJSON({ok:false,error:{code,differences,...retry}});
  else if(differences)for(const [field,values] of Object.entries(differences))console.error(field,JSON.stringify(values,null,2));
  console.error(code);
  if (retry && !process.argv.includes("--json")) {
    if (code === "NODE_REJECTED_INVALID_ARGUMENT") {
      console.error("The node rejected the unlock parameters. Check wallet_unlock_max_ttl on that node.");
    }
    console.error(`The original request was for ${retry.pending_seconds} seconds. Its signature expires at ${new Date(retry.original_expires_at).toLocaleString("en-US", {timeZoneName:"short"})}. After it expires, retry with a new --seconds value and omit --operation so the CLI can check the original request with the node.`);
  }
  process.exitCode = 1;
}
