import { randomBytes, randomUUID } from "node:crypto";
import { openSync, closeSync, readSync, fstatSync, constants } from "node:fs";
import { Vault } from "../state/vault.js";
import { token, readNode } from "../nodes/registry.js";
import { post } from "../nodes/transport.js";
import { signCommand, zero } from "../protocol/wire.js";
import { readPassphrase } from "../identity/passphrase.js";
import { binary, map } from "../protocol/binding.js";
import {
  buildGrant,
  newPair,
  newBinding,
  type Kind,
  type Pair,
  type Binding,
  type Secrets,
} from "./grant.js";

export type Task = {
  id: string;
  wallet: string;
  kind: Kind;
  aliases: [string, string];
  pair: Pair;
  binding: Binding;
  body: string;
  proof: string;
  digest: string;
  boxes: string[];
  options: string;
  replacement?: { session: string; config: string; originalLocal: string };
};
export function readRecoveryKeyFile(file: string) {
  const fd = openSync(file, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  const key = Buffer.alloc(32);
  try {
    const st = fstatSync(fd);
    if (!st.isFile() || st.size !== 32 || readSync(fd, key, 0, 32, 0) !== 32)
      throw Error("RECOVERY_KEY_MUST_BE_RAW32");
    return key;
  } catch (error) {
    key.fill(0);
    throw error;
  } finally {
    closeSync(fd);
  }
}

export function loadTask(v: Vault, id: string): Task {
  const task = v.get<Task>("task/" + token(id));
  if (!task) throw Error("TASK_NOT_FOUND");
  return task;
}
export function activeTask(v: Vault, id: string): Task {
  const task = loadTask(v,id);
  const policy = readNode(v, task.aliases[1]).pin;
  const restored = v.get<{task:string;aliases:[string,string];wire:string;pair:string;config:string;session?:string}>(
    ["recovered-wallet", policy.environment, policy.instance_id, task.wallet].join("/"));
  const renewed = v.get<Binding & {pair?:string}>("active-binding/"+id);
  if (!restored || restored.task !== id) return {...task, binding:renewed ?? task.binding};
  const local = readNode(v,restored.aliases[0]).pin;
  const pair = v.get<Pair>(["pair",policy.environment,local.instance_id,policy.instance_id].join("/"));
  if (policy.role !== "policy" || local.role !== "local" || local.environment !== policy.environment ||
      restored.aliases[1] !== task.aliases[1] || pair?.id !== restored.pair)
    throw Error("WALLET_SCOPE_MISMATCH");
  // Earlier vaults saved the replacement session separately from the completion.
  const session = restored.session ?? v.namesUnder("replacement/").map(name =>
    v.get<{id:string;wireBinding:string}>(name)).find(g => g?.wireBinding === restored.wire)?.id;
  if (!session) throw Error("REPLACEMENT_RECEIPT_REQUIRED");
  const binding = renewed?.pair === pair.id ? renewed : {
    ...task.binding, wire:restored.wire, expires:Number(map(binary(restored.wire,8192)).get(17)),
  };
  return {...task, aliases:restored.aliases, pair, binding,
    replacement:{session,config:restored.config,originalLocal:task.aliases[0]}};
}

export function activeConfig(v: Vault, task: Task) {
  const refresh = v.get<{config:string;session:string;pair?:string}>("active-config/"+task.id);
  return task.replacement && refresh?.pair !== task.pair.id ? task.replacement : refresh;
}

export function recoveryKey(v: Vault, task: Task, side: number) {
  const alias = side === 0 && task.replacement ? task.replacement.originalLocal : task.aliases[side];
  return v.readRecoveryKey(readNode(v,alias).pin,task.wallet,task.id);
}
export function bindingRenewalWriter(v: Vault, id: string): string | undefined {
  const operation = v.get<string>("binding-renewing/" + id);
  // Older vaults also have this lock for inspections which could never write to a node.
  return operation && v.get("binding-renewal/" + operation + "/checked") ? operation : undefined;
}
export async function submit(v: Vault, task: Task) {
  const results = await Promise.all(
    task.aliases.map(async (alias, i) => {
      try {
        const node = readNode(v, alias);
        const reply = await post(node, "/v1/admin/tasks:submit", {
          body: task.body,
          proof: task.proof,
          ...(task.boxes[i] ? { sealed_input: task.boxes[i] } : {}),
        }, "POST", task.wallet);
        if (reply.task_id !== task.id || typeof reply.phase !== "string")
          throw Error("UNEXPECTED_TASK");
        v.set("accepted/" + task.id + "/" + alias, reply.phase);
        return { alias, phase: reply.phase };
      } catch (error) {
        return {
          alias,
          phase: "UNCONFIRMED",
          reason:
            error instanceof Error && /^[A-Z_]+$/.test(error.message)
              ? error.message
              : "TRANSPORT_ERROR",
        };
      }
    }),
  );
  return { task_id: task.id, wallet: task.wallet, nodes: results };
}
export async function createTask(v: Vault, kind: Kind, wallet: string, o: Record<string, string>) {
  token(wallet);
  const aliases: [string, string] = [token(o.local), token(o.policy)];
  const pins = aliases.map((alias) => readNode(v, alias).pin);
  const [a, b] = pins;
  if (
    a.role !== "local" ||
    b.role !== "policy" ||
    a.environment !== b.environment ||
    a.instance_id === b.instance_id ||
    a.device_public_key === b.device_public_key ||
    a.recipient_id === b.recipient_id
  )
    throw Error("NODE_SCOPE_MISMATCH");
  const scope = [a.environment, a.instance_id, b.instance_id].join("/");
  for (const pin of [a, b])
    if (!v.get("head/" + pin.environment + "/" + pin.instance_id))
      throw Error("NODE_PROGRESS_REQUIRED");
  const intent = "intent/" + scope + "/" + wallet + "/" + kind;
  const options = JSON.stringify([
    aliases,
    o["key-ref"],
    o["binding-ttl"],
    o["backup-a"],
    o["backup-b"],
  ]);
  const prior = v.get<string>(intent);
  const id = token(o.task ?? prior ?? randomUUID());
  if (prior) {
    const old = loadTask(v, prior);
    if (prior !== id || options !== old.options) throw Error("TASK_INTENT_CONFLICT");
    if (v.get("complete/" + id)) return { task_id: id, result: v.get("complete/" + id) };
    return submit(v, old);
  }
  const pairKey = "pair/" + scope,
    bindingKey = "binding/" + scope + "/" + wallet;
  const oldPair = v.get<Pair>(pairKey);
  const oldBinding = v.get<Binding>(bindingKey);
  if (v.get("task/" + id) || (kind === "KEYGEN" ? !oldBinding || !oldPair : !!oldBinding))
    throw Error("WALLET_BINDING_CONFLICT");
  if (kind === "KEYGEN") {
    const bindTask = v.get<string>("intent/" + scope + "/" + wallet + "/WALLET_BIND");
    if (!bindTask || !v.get("complete/" + bindTask)) throw Error("COMMITTED_EMPTY_BINDING_REQUIRED");
  }
  const issued = Date.now();
  if (oldPair && !v.get("pair-confirmed/" + oldPair.id)) throw Error("PAIR_CONFIRMATION_REQUIRED");
  const expires = Math.min(issued + 300000, oldBinding?.expires ?? Infinity);
  if (expires <= issued) throw Error("WALLET_BINDING_EXPIRED");
  const ttl = Number(o["binding-ttl"] ?? 2592000);
  if (!Number.isSafeInteger(ttl) || ttl < 300 || ttl > 31536000) throw Error("INVALID_BINDING_TTL");
  const pair = oldPair ?? newPair(a, b, issued, expires);
  const binding =
    oldBinding ??
    newBinding(a, b, pair, wallet, token(o["key-ref"] ?? wallet), issued, issued + ttl * 1000);
  if (o["key-ref"] && binding.keyRef !== o["key-ref"]) throw Error("KEY_REF_MISMATCH");
  let destinations: [string, string] | undefined;
  if (o["backup-a"] || o["backup-b"]) {
    destinations = [o["backup-a"] ?? "local", o["backup-b"] ?? "local"];
    if (kind === "WALLET_BIND" || destinations.some((x) => x !== "local" && !/^[a-f0-9]{64}$/.test(x)))
      throw Error("INVALID_BACKUP_DESTINATION");
  }
  const secrets: Secrets[] = [];
  let task: Task;
  try {
    if (kind !== "WALLET_BIND")
      for (const [i, side] of ["a", "b"].entries()) {
        const fd = o["password-" + side + "-fd"];
        const file = o["recovery-" + side];
        const recovery = file === undefined ? randomBytes(32) : readRecoveryKeyFile(file);
        const secret = { recovery, password: Buffer.alloc(0) as Buffer };
        secrets.push(secret);
        secret.password = await readPassphrase(
          fd === undefined ? undefined : Number(fd),
          aliases[i] + "/" + wallet + " wallet password: ",
        );
      }
    if (secrets.length && secrets[0].recovery.equals(secrets[1].recovery))
      throw Error("SEPARATE_RECOVERY_KEYS_REQUIRED");
    const grant = await buildGrant(
      [a, b],
      pair,
      binding,
      wallet,
      id,
      kind,
      !oldPair,
      issued,
      expires,
      secrets,
      destinations,
    );
    const { proof } = signCommand(v.identity, {
      env: a.environment,
      instance: a.instance_id,
      operation: id,
      type: grant.type,
      digest: grant.digest,
      issued,
      expires,
      sequence: 1,
      previous: zero,
    });
    task = {
      wallet,
      id,
      kind,
      aliases,
      pair,
      binding,
      body: grant.wire.toString("base64"),
      proof,
      digest: grant.digest.toString("hex"),
      boxes: grant.boxes,
      options,
    };
    v.transaction(() => {
      v.assertCurrentSigner();
      if(v.get("rotation/active"))throw Error("OWNER_ROTATION_PENDING");
      if (
        v.get(intent) ||
        v.get("task/" + id) ||
        v.get<Pair>(pairKey)?.wire !== oldPair?.wire ||
        v.get<Binding>(bindingKey)?.wire !== oldBinding?.wire
      )
        throw Error("CONCURRENT_TASK_RETRY");
      v.set("task/" + id, task);
      v.set(intent, id);
      v.set(pairKey, pair);
      v.set(bindingKey, binding);
      for (const [i, secret] of secrets.entries()) {
        v.saveRecoveryKey(pins[i], wallet, id, secret.recovery);
        const remember = i === 0 ? o["remember-a"] : o["remember-b"];
        if (remember)
          v.set("pending-password/" + id + "/" + aliases[i], secret.password.toString("base64"));
      }
    });
  } finally {
    for (const s of secrets) {
      s.recovery.fill(0);
      s.password.fill(0);
    }
  }
  return submit(v, task);
}
