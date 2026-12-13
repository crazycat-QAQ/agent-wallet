import { captureBackup } from "./recovery-catalog.js";
import { confirmCreationPassword } from "./password.js";
import { randomUUID } from "node:crypto";
import { readNode, type Registration } from "../nodes/registry.js";
import { reserve, acknowledge, releaseExpired } from "../nodes/sequence.js";
import { commandProgress } from "../nodes/command-progress.js";
import { post } from "../nodes/transport.js";
import { fields, encode, hash, signCommand } from "../protocol/wire.js";
import { credentialVersion, type Vault } from "../state/vault.js";
import type { Task } from "./tasks.js";
import {
  decodeMap,
  ownerProofHash,
  verifyRecord,
  readCommit,
  readView,
  type View,
  type Commit,
} from "./receipts.js";

export class ReceiptMismatch extends Error {
  constructor(readonly differences:Record<string,Record<string,string>>) { super("CREATION_RECEIPTS_DISAGREE"); }
}

type Action = "task.inspect" | "task.events" | "task.receipt";
type Observation = { view: View; receipt: string };
type Evidence = { commit: Commit; receipt: string };
type Head = { sequence: number; hash: string; pending?: ReturnType<typeof reserve> };

// Only disposable task reads can be reissued from the last verified cursor.
// Never infer the outcome of a write from the sequence number alone.
async function reconcileRead(v: Vault, node: Registration, scope: string, head: Head) {
  const pending = head.pending!;
  const msg = decodeMap(Buffer.from(pending.proof, "base64")).get(1);
  const expiry = msg.get(7);
  if (msg.get(1).get(8) !== "wallet.task.read.v1" || !Number.isSafeInteger(expiry))
    throw Error("NODE_COMMAND_PENDING");
  if (Date.now() < expiry) return false;
  const pin = node.pin;
  const progress = await commandProgress(node,v.identity,credentialVersion(v.identity,pin.environment,pin.instance_id));
  if (progress.head_sequence === String(head.sequence+1) && progress.head_hash === pending.hash) {
    acknowledge(v,scope,pending,()=>{});
  } else {
    if (progress.observed_at_ms === undefined || progress.observed_at_ms < expiry) return false;
    releaseExpired(v,scope,pending.hash,progress.head_sequence,progress.head_hash,()=>{});
  }
  return true;
}

async function query(
  v: Vault,
  task: Task,
  alias: string,
  node: Registration,
  other: Registration,
  action: Action,
  resolvingPrevious = false,
) {
  const pin = node.pin,
    scope = pin.environment + "/" + pin.instance_id;
  const slot = task.id + "/" + alias;
  const reserveQuery = () =>
    reserve(v, scope, JSON.stringify([task.id, action]), (sequence, previous) => {
      const operation = randomUUID(),
        issued = Date.now();
      let payload = Buffer.from(task.id);
      if (action === "task.events") {
        const last = v.get<Observation>("events/" + slot)?.view;
        const cursors = Buffer.alloc(16);
        cursors.writeBigUInt64BE(BigInt(last?.binding_cursor ?? 0));
        cursors.writeBigUInt64BE(BigInt(last?.mpc_cursor ?? 0), 8);
        payload = Buffer.concat([cursors, payload]);
      }
      const domain = "agent-wallet/peer-control/v1";
      const raw = encode(
        fields(
          domain,
          1,
          action,
          pin.environment,
          pin.instance_id,
          task.pair.id,
          operation,
          task.wallet,
          1,
          "",
          payload,
          Buffer.alloc(0),
        ),
      );
      return {
        body: raw.toString("base64"),
        ...signCommand(v.identity, {
          env: pin.environment,
          instance: pin.instance_id,
          operation,
          type: "wallet.task.read.v1",
          digest: hash(domain + "\0", raw),
          sequence,
          previous: Buffer.from(previous, "hex"),
          issued,
          expires: issued + 300000,
        }),
      };
    });
  let pending!: ReturnType<typeof reserve>;
  const reply = await post(node, "/v1/admin/peer-control", () => {
    pending = reserveQuery();
    return { body: pending.body, proof: pending.proof };
  });
  const creation = action === "task.receipt",
    operation = decodeMap(Buffer.from(pending.body, "base64")).get(7);
  const record = verifyRecord(
    reply.receipt,
    pin,
    other.pin,
    task,
    action,
    creation ? task.id : operation,
    creation ? Buffer.from(task.digest, "hex") : ownerProofHash(pending.proof),
  );
  if (creation) {
    const observation = v.get<Observation>("view/" + slot);
    if (!observation) throw Error("MISSING_INSPECTION");
    const commit = readCommit(record, observation.view);
    acknowledge(v, scope, pending, () => v.set("commit/" + slot, { commit, receipt: reply.receipt }));
  } else {
    const view = readView(record, task, pin);
    acknowledge(v, scope, pending, () => {
      // A status call does not display events. Leave this page available to task events.
      if (resolvingPrevious && action === "task.events") return;
      v.set((action === "task.events" ? "events/" : "view/") + slot, { view, receipt: reply.receipt });
    });
  }
}
export async function status(v: Vault, task: Task, events: boolean) {
  const nodes = task.aliases.map((alias) => readNode(v, alias));
  const result = await Promise.all(
    task.aliases.map(async (alias, i) => {
      const slot = task.id + "/" + alias,
        node = nodes[i],
        other = nodes[1 - i];
      const action = events ? "task.events" : "task.inspect";
      try {
        const scope = node.pin.environment + "/" + node.pin.instance_id;
        const head = v.get<Head>("head/" + scope);
        if (head?.pending) {
          const prior = (["task.inspect","task.events","task.receipt"] as Action[])
            .find(kind => head.pending?.intent === JSON.stringify([task.id,kind]));
          if (!prior) throw Error("NODE_COMMAND_PENDING");
          if (!(await reconcileRead(v,node,scope,head)) && prior !== action)
            await query(v, task, alias, node, other, prior, true);
        }
        await query(v, task, alias, node, other, action);
        const view = v.get<Observation>((events ? "events/" : "view/") + slot)!.view;
        if (events)
          return {
            alias,
            phase: view.phase,
            binding_cursor: view.binding_cursor,
            mpc_cursor: view.mpc_cursor,
            binding_events: view.binding_events ?? [],
            mpc_events: view.mpc_events ?? [],
          };
        if (view.creation_state === "CREATE_COMMITTED" && !v.get("commit/" + slot))
          await query(v, task, alias, node, other, "task.receipt");
        const commit = v.get<Evidence>("commit/" + slot)?.commit;
        const passwordCheck = commit && await confirmCreationPassword(v, node, task.wallet, "pending-password/" + slot);
        const backup_catalog = commit && await captureBackup(v, task, alias, commit);
        return { alias, phase: view.phase, commit, password_check: passwordCheck, backup_catalog };
      } catch (error) {
        return {
          alias,
          phase: "UNCONFIRMED",
          last_verified_phase: v.get<Observation>("view/" + slot)?.view.phase,
          reason:
            error instanceof Error && /^[A-Z_]+$/.test(error.message)
              ? error.message
              : "NODE_QUERY_FAILED",
        };
      }
    }),
  );
  let state = "PENDING";
  if (!events && result.every((r) => r.phase !== "UNCONFIRMED")) {
    const [a, b] = result.map((n) => n.commit);
    if (task.kind === "WALLET_BIND" && result.every((n) => n.phase === "BINDING_COMPLETED"))
      state = "BINDING_COMPLETED";
    if (a && b) {
      const differences:Record<string,Record<string,string>>={};
      for(const field of ["session","descriptor","config","root","chain"] as const) {
        if(a[field]!==b[field])differences[field]={[task.aliases[0]]:a[field],[task.aliases[1]]:b[field]};
      }
      if(Object.keys(differences).length)throw new ReceiptMismatch(differences);
      state = "CREATE_COMMITTED";
    }
    if (state !== "PENDING")
      v.transaction(() => {
        v.set("complete/" + task.id, { state, config: a?.config });
        v.set("pair-confirmed/" + task.pair.id, true);
        if (state === "CREATE_COMMITTED") {
          for (const { pin } of nodes)
            v.set(["mpc-created", pin.environment, pin.instance_id, task.wallet].join("/"), task.id);
        }
      });
  }
  return {
    task_id: task.id,
    wallet: task.wallet,
    ...(events ? {} : { state, pair_id: task.pair.id, key_ref: task.binding.keyRef }),
    nodes: result,
  };
}
