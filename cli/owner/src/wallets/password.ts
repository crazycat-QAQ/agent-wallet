import { setTimeout as delay } from "node:timers/promises";
import { randomUUID } from "node:crypto";
import { readPassphrase } from "../identity/passphrase.js";
import { checkSecretRecipient, readNode, token, type Registration } from "../nodes/registry.js";
import { reserve, acknowledge, releaseExpired } from "../nodes/sequence.js";
import { post } from "../nodes/transport.js";
import { binary, map } from "../protocol/binding.js";
import { managementRequest, operationLookup, operationReceipt } from "../protocol/remote-management.js";
import { encode, fields, hash, signCommand, zero } from "../protocol/wire.js";
import type { Vault } from "../state/vault.js";

const domain = "agent-wallet/local-management-body/v1";
type Credential = { version: string; value?: string; remember: boolean; pending?: string };
type Change = { wallet: string; expected: string; remember: boolean; candidate?: string;
  packet: Awaited<ReturnType<typeof managementRequest>>; hash: string; expires: number;
  settled?: boolean; retired?: boolean };
const scope = (n: Registration) => n.pin.environment + "/" + n.pin.instance_id;
const credentialKey = (n: Registration, wallet: string) => "wallet-password/" + scope(n) + "/" + wallet;

async function currentVersion(v: Vault, n: Registration, wallet: string) {
  const pin = n.pin, query = randomUUID(), issued = Date.now();
  const body = encode(fields(domain, 1, "wallet.protector-status", pin.environment, pin.instance_id, wallet,
    query, "", "", 0, 0, "", Buffer.alloc(33), zero, zero, zero, ""));
  const { proof } = signCommand(v.identity, { env: pin.environment, instance: pin.instance_id, wallet,
    operation: query, type: "wallet.protector-status.v1", digest: hash(domain + "\0", body),
    sequence: 1, previous: zero, issued, expires: issued + 60000 });
  const view = await post(n, "/v1/admin/wallets/" + wallet + ":protector-status", { body: body.toString("base64"), proof });
  const version = view.current_version;
  if (view.environment !== pin.environment || view.instance_id !== pin.instance_id || view.role !== pin.role ||
      view.wallet_id !== wallet || view.query_id !== query || typeof version !== "string" ||
      !/^[1-9][0-9]{0,18}$/.test(version) || BigInt(version) >= 1n << 63n) throw Error("NODE_RESPONSE_INVALID");
  return version;
}

function savedPassword(version: string, saved?: Credential, current?: Credential) {
  if (saved?.value && !saved.pending && saved.version === version &&
      current?.version === version && !current.pending && current.value === saved.value)
    return Buffer.from(saved.value,"base64");
}

function promptPassword(n: Registration, wallet: string, fd?: string) {
  return readPassphrase(fd === undefined ? undefined : Number(fd), n.pin.instance_id + "/" + wallet + " wallet password: ");
}

export async function walletPassword(v: Vault, n: Registration, wallet: string, fd?: string) {
  checkSecretRecipient(n,wallet);
  const key = credentialKey(n, wallet);
  const saved = v.get<Credential>(key);
  if (fd === undefined && saved?.value && !saved.pending) {
    const version = await currentVersion(v,n,wallet);
    const password = savedPassword(version,saved,v.get<Credential>(key));
    if (password) return password;
  }
  return promptPassword(n,wallet,fd);
}

// Creation wraps each newly generated WDK at version one. Only a verified
// creation receipt may hand its saved candidate to this version check.
export async function confirmCreationPassword(v: Vault, n: Registration, wallet: string, candidate: string) {
  if (!v.get(candidate)) return;
  let version: string;
  try {
    version = await currentVersion(v, n, wallet);
  } catch (error) {
    // The creation receipt is already verified. Retain the encrypted candidate for the next status read.
    const reason = error instanceof Error && /^[A-Z_]+$/.test(error.message) ? error.message : "NODE_QUERY_FAILED";
    return { state: "PENDING", reason };
  }
  const key = credentialKey(n,wallet);
  v.transaction(() => {
    const value = v.get<string>(candidate), old = v.get<Credential>(key);
    if (value && !old && version === "1") v.set(key,{version,value,remember:true});
    v.remove(candidate);
  });
}

export async function changePassword(v: Vault, cmd: string, wallet: string, opts: Record<string,string>) {
  token(wallet);
  const n = readNode(v,token(opts.node)), op = token(opts.operation), sk = scope(n);
  if (cmd === "change-password") checkSecretRecipient(n,wallet);
  const key = credentialKey(n,wallet), slot = "change-password/" + sk + "/" + op;
  const load = () => v.get<Change>(slot);
  let record = load();
  if (record && (record.wallet !== wallet || opts.remember && !record.remember || opts.once && record.remember)) throw Error("PASSWORD_OPERATION_CONFLICT");
  if (record && (opts["new-password-fd"] !== undefined || opts["old-password-fd"] !== undefined)) throw Error("RESUME_WITHOUT_PASSWORD_INPUT");
  if (!record) {
    if (cmd !== "change-password") throw Error("UNKNOWN_PASSWORD_CHANGE");
    const head = v.get<{sequence:number;hash:string}>("head/" + sk);
    if (!head) throw Error("NODE_PROGRESS_REQUIRED");
    // Bind the saved password and the change command to the same authenticated
    // version. A concurrent local change during the read disables autofill.
    const fd = opts["old-password-fd"], saved = v.get<Credential>(key);
    const expected = await currentVersion(v,n,wallet), previous = v.get<Credential>(key);
    checkSecretRecipient(n,wallet);
    const remember = opts.remember ? true : opts.once ? false : previous?.remember ?? false;
    const old = (fd === undefined ? savedPassword(expected,saved,previous) : undefined) ?? await promptPassword(n,wallet,fd);
    let next: Buffer | undefined;
    try {
      next = await readPassphrase(opts["new-password-fd"] === undefined ? undefined : Number(opts["new-password-fd"]), "New wallet password: ");
      const issued = Date.now(), expires = issued + 300000;
      const packet = await managementRequest(v.identity,n.pin,{action:"wallet.change-protector",wallet,operation:op,expectedWrapperVersion:BigInt(expected)},
        {password:old,newPassword:next},{sequence:head.sequence+1,previous:Buffer.from(head.hash,"hex"),issued,expires});
      const digest = hash("agent-wallet/owner-command/v1", encode(map(binary(packet.proof,8192)).get(1))).toString("hex");
      const candidate = remember ? next.toString("base64") : undefined;
      const reservation = reserve(v,sk,slot,(sequence,last) => {
        if (sequence !== head.sequence + 1 || last !== head.hash || load()) throw Error("NODE_PROGRESS_CONFLICT");
        v.set(slot,{wallet,expected,packet,hash:digest,expires,candidate,remember});
        v.set(key,{...v.get<Credential>(key) ?? {version:expected,remember:false},pending:op});
        return {...packet,hash:digest};
      });
      if (reservation.hash !== digest) throw Error("PASSWORD_OPERATION_CONFLICT");
    } finally { old.fill(0); next?.fill(0); }
    record = load();
    if (!record || record.wallet !== wallet)
      throw Error("PASSWORD_OPERATION_CONFLICT");
  }
  const original = record, q = {action:"wallet.change-protector" as const,wallet,expectedWrapperVersion:BigInt(record.expected),operation:op};
  const body = binary(record.packet.body,8192), query = randomUUID(), issued = Date.now();
  const progress = !record.settled && issued >= record.expires;
  let receipt = operationReceipt(await post(n,"/v1/admin/operations:read",
    operationLookup(v.identity,n.pin,q,body,query,{issued,expires:issued+60000},progress)),n.pin,q,body,query,progress);
  if (receipt.phase === "UNOBSERVED") {
    const p = receipt.progress as {observed_at_ms:number;head_sequence:string;head_hash:string} | undefined;
    if (!record.retired && p && p.observed_at_ms >= record.expires) {
      releaseExpired(v,sk,record.hash,p.head_sequence,p.head_hash,() => {
        v.set(slot,{...original,candidate:undefined,retired:true});
        const saved=v.get<Credential>(key);
        if(saved?.pending===op) v.set(key,{...saved,pending:undefined});
      },() => load()?.retired === true);
      record.retired = true;
    }
    if(record.retired) return {...receipt,next_action:"use_new_operation_id"};
    if (cmd === "change-password" && !progress) {
      for (let attempt = 0; ; attempt++) {
        try {
          receipt = operationReceipt(await post(n,"/v1/admin/wallets/"+wallet+":change-protector",record.packet,"POST",wallet),n.pin,q,body);
          break;
        } catch (error) {
          if (!(error instanceof Error) || error.message !== "NODE_REJECTED_PROTECTOR_BUSY" || attempt >= 4) throw error;
          await delay(100 * 2 ** attempt);
          const now=Date.now(), id=randomUUID();
          if (now >= record.expires) throw error;
          const state=operationLookup(v.identity,n.pin,q,body,id,{issued:now,expires:now+60000});
          receipt=operationReceipt(await post(n,"/v1/admin/operations:read",state),n.pin,q,body,id);
          if(receipt.phase !== "UNOBSERVED") break;
        }
      }
    }
  }
  if (receipt.phase === "COMPLETED" || receipt.phase === "FAILED") {
    acknowledge(v,sk,{...record.packet,hash:record.hash,intent:slot},() => {
      const saved = v.get<Credential>(key), live = load();
      if (!live || live.hash !== original.hash) throw Error("PASSWORD_OPERATION_CONFLICT");
      if (saved?.pending === op) {
        if (receipt.phase === "COMPLETED") {
          const result=receipt.result as {applied_version:string;current_version:string};
          v.set(key,{version:result.current_version,remember:live.remember,
            value:result.applied_version===result.current_version && live.remember ? live.candidate : undefined});
        } else v.set(key,{...saved,pending:undefined});
      }
      v.set(slot,{...live,candidate:undefined,settled:true});
    },() => load()?.settled === true);
  }
  return receipt;
}
