import { randomUUID } from "node:crypto";
import { walletPassword } from "./password.js";
import { lookup } from "../nodes/binding-delivery.js";
import { readNode, token, type Pin } from "../nodes/registry.js";
import { acknowledge, releaseExpired, reserve, type SignedRequest } from "../nodes/sequence.js";
import { post } from "../nodes/transport.js";
import { binary, map } from "../protocol/binding.js";
import { sealNodeInput } from "../protocol/node-input.js";
import { fields, encode, hash, signCommand } from "../protocol/wire.js";
import type { Vault } from "../state/vault.js";
import { activeConfig, activeTask } from "./tasks.js";

const domain = "agent-wallet/peer-control/v1";
export class UnlockRetryError extends Error {
  constructor(code: string, readonly seconds: number, readonly expires: number) {
    super(code);
  }
}

type Unlock = SignedRequest & {
  task: string;
  wallet: string;
  seconds: number;
  digest: string;
  expires: number;
  authorized?: boolean;
  retired?: boolean;
  leaseExpiry?: number;
};

export async function unlockBody(pin: Pin, pair: string, wallet: string, version: number, op: string, config: string, seconds: number, password: Buffer, action="mpc.wallet.unlock") {
  const payload = Buffer.alloc(36);
  Buffer.from(config, "hex").copy(payload);
  payload.writeUInt32BE(seconds, 32);
  if (password.length < 1 || password.length > 1024) throw Error("INVALID_WALLET_PASSWORD_LENGTH");
  const body = fields(
    domain, 1, action, pin.environment, pin.instance_id, pair, op,
    wallet, version, "", payload, Buffer.alloc(0),
  );
  const role = Buffer.from(pin.role);
  const roleSize = Buffer.alloc(2);
  roleSize.writeUInt16BE(role.length);
  const recipientVersion = Buffer.alloc(4);
  recipientVersion.writeUInt32BE(pin.recipient_version);
  const info = Buffer.concat([
    Buffer.from("agent-wallet/mpc-wallet-unlock-input/v1\0"), roleSize, role,
    hash(domain + "\0", encode(body)), recipientVersion, Buffer.from(pin.recipient_id, "hex"),
  ]);
  body.set(12, await sealNodeInput(pin, info, password, Buffer.alloc(0)));
  return encode(body);
}

type UnlockResult = {
  operation_id: string; instance_id: string; wallet_id: string; active_config_id: string;
} & ({ state: "LEASE_ISSUED"; expires_at: number } | { state: "UNLOCK_AUTHORIZED"; next_action: string });

export async function unlockMPC(v: Vault, wallet: string, opts: Record<string, string>): Promise<UnlockResult> {
  token(wallet);
  const alias = token(opts.node);
  const node = readNode(v, alias);
  const pin = node.pin;
  const scope = pin.environment + "/" + pin.instance_id;
  const prefix = "mpc-unlock/" + scope + "/";
  const head = v.get<{ pending?: { intent: string } }>("head/" + scope);
  const candidate = head?.pending?.intent;
  const resume = candidate?.startsWith(prefix) && v.get<Unlock>(candidate)?.wallet === wallet
    ? candidate.slice(prefix.length) : undefined;
  const op = token(opts.operation ?? resume ?? randomUUID());
  const slot = prefix + op;
  let record = v.get<Unlock>(slot);
  const recovered = v.get<{task:string;aliases:string[];wire:string;pair:string;config:string}>("recovered-wallet/"+scope+"/"+wallet);
  const taskID = opts.task ?? record?.task ?? recovered?.task ?? v.get<string>("mpc-created/" + scope + "/" + wallet);
  if (!taskID) throw Error("COMMITTED_CREATION_TASK_REQUIRED");
  if(recovered && recovered.task!==taskID)throw Error("WALLET_SCOPE_MISMATCH");
  const task = activeTask(v, taskID);
  const completed = v.get<{ state: string; config: string }>("complete/" + taskID);
  const side = pin.role === "local" ? 0 : 1;
  if (task.aliases[side] !== alias || task.wallet !== wallet || completed?.state !== "CREATE_COMMITTED" ||
      !/^[a-f0-9]{64}$/.test(completed.config)) throw Error("COMMITTED_CREATION_TASK_REQUIRED");
  const seconds = Number(opts.seconds ?? record?.seconds ?? 120);
  if (!Number.isInteger(seconds) || seconds < 1 || seconds > 86400) throw Error("INVALID_UNLOCK_DURATION");
  if (opts[side === 0 ? "password-b-fd" : "password-a-fd"] !== undefined) throw Error("USAGE");
  // An original receipt describes the config and binding targeted by that operation.
  const originalBody = record ? map(binary(record.body,8192)) : undefined;
  const version = originalBody?.get(9) ?? map(binary(task.binding.wire, 8192)).get(14);
  const config = originalBody ? originalBody.get(11).subarray(0,32).toString("hex")
    : activeConfig(v,task)?.config ?? completed.config;
  const result = { operation_id: op, instance_id: pin.instance_id, wallet_id: wallet, active_config_id: config };
  const authorizedResult = { ...result, state: "UNLOCK_AUTHORIZED", next_action: "use_new_operation_for_new_lease" } as const;
  const isNew = !record;
  if (!record) {
    const fd = opts[side === 0 ? "password-a-fd" : "password-b-fd"];
    const password = await walletPassword(v,node,wallet,fd);
    try {
      const raw = await unlockBody(pin, task.pair.id, wallet, version, op, config, seconds, password);
      const digest = hash(domain + "\0", raw);
      reserve(v, scope, slot, (sequence, last) => {
        if (v.get(slot)) throw Error("UNLOCK_OPERATION_CONFLICT");
        const issued = Date.now(), expires = issued + 300000;
        const command = signCommand(v.identity, {
          env: pin.environment, instance: pin.instance_id, wallet, operation: op,
          type: "mpc.wallet.unlock.v1", digest, sequence, previous: Buffer.from(last, "hex"), issued, expires,
        });
        const packet = { ...command, body: raw.toString("base64") };
        v.set(slot, { ...packet, wallet, task: taskID, seconds, digest: digest.toString("hex"), expires });
        return packet;
      });
    } finally {
      password.fill(0);
    }
    record = v.get<Unlock>(slot)!;
  }
  const changeDuration = record.seconds !== seconds;
  if (record.wallet !== wallet || record.task !== taskID ||
      (changeDuration && (opts.operation !== undefined || op !== resume))) throw Error("UNLOCK_OPERATION_CONFLICT");
  if (record.retired) throw Error("UNLOCK_OPERATION_EXPIRED_USE_NEW_ID");
  if (record.leaseExpiry) return { ...result, state: "LEASE_ISSUED", expires_at: record.leaseExpiry };
  const pending = { ...record, intent: slot };
  const save = (update: Partial<Unlock>) => acknowledge(
    v, scope, pending,
    () => v.set(slot, { ...v.get<Unlock>(slot)!, ...update }),
    () => v.get<Unlock>(slot)?.authorized === true,
  );
  let authorized = false;
  if (!isNew) {
    const evidence = await lookup(v, node, record, op, wallet);
    if (evidence.phase === "COMMITTED") {
      if (JSON.parse(binary(evidence.result, 1024).toString()).state !== "UNLOCK_AUTHORIZED") throw Error("UNLOCK_RESULT_MISMATCH");
      save({ authorized: true });
      authorized = true;
      const currentVersion=map(binary(task.binding.wire,8192)).get(14);
      const currentConfig=activeConfig(v,task)?.config ?? completed.config;
      if (changeDuration || evidence.original_expired === true || currentVersion!==version || currentConfig!==config) return authorizedResult;
    } else if (record.authorized) {
      throw Error("NODE_PROGRESS_CONFLICT");
    } else if (evidence.original_expired === true) {
      releaseExpired(v, scope, record.hash, evidence.head_sequence, evidence.head_hash,
        () => v.set(slot, { ...record, retired: true }),
        () => v.get<Unlock>(slot)?.retired === true);
      // Only an implicit retry with a different duration requests a new lease.
      // Re-read the task and use a fresh ID so the original proof is never repurposed.
      if (changeDuration) return unlockMPC(v, wallet, { ...opts, task: taskID, operation: randomUUID() });
      throw Error("UNLOCK_OPERATION_EXPIRED_USE_NEW_ID");
    } else if (changeDuration) {
      throw new UnlockRetryError("UNLOCK_OPERATION_CONFLICT", record.seconds, record.expires);
    }
  }
  let response;
  try {
    response = await post(node, "/v1/admin/peer-control", { body: record.body, proof: record.proof }, "POST", wallet);
  } catch (error) {
    const staleLease = ["NODE_REJECTED_INVALID_LEASE", "NODE_REJECTED_WALLET_LOCKED", "NODE_REJECTED_REPLAY_DETECTED", "NODE_REJECTED_AUTHENTICATION_EXPIRED"];
    if (authorized && error instanceof Error && staleLease.includes(error.message)) return authorizedResult;
    if (!authorized && error instanceof Error && error.message === "NODE_REJECTED_INVALID_ARGUMENT") {
      throw new UnlockRetryError(error.message, record.seconds, record.expires);
    }
    throw error;
  }
  const lease = JSON.parse(binary(response.payload, 1024).toString());
  if (response.state !== "WALLET_UNLOCKED" || response.hash !== record.digest || response.version !== version ||
      lease.instance_id !== pin.instance_id || lease.wallet_id !== wallet || lease.active_config_id !== config ||
      !Number.isSafeInteger(lease.expires_at) || lease.expires_at <= 0 || lease.expires_at > record.expires + seconds * 1000)
    throw Error("UNLOCK_RESULT_MISMATCH");
  save({ authorized: true, leaseExpiry: lease.expires_at });
  return { ...result, state: "LEASE_ISSUED", expires_at: lease.expires_at };
}
