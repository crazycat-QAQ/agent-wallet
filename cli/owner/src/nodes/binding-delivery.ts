import { randomUUID } from "node:crypto";
import { type Vault } from "../state/vault.js";
import { readNode, type Registration } from "./registry.js";
import { releaseExpired, acknowledge, reserve } from "./sequence.js";
import { binary } from "../protocol/binding.js";
import { hash, signCommand, zero } from "../protocol/wire.js";
import { post } from "./transport.js";
const lookupType = "agent.binding.installation.read.v1";
export type Receipt = Record<string, unknown>;
export type Delivery = {
  operation: string;
  node: string;
  wallet?: string;
  path: string;
  type: string;
  body: Buffer;
  digest: Buffer;
  validUntil?: number;
  policy?: { manifest: string; possession?: string };
  method?: "PUT";
};
// Read evidence without allocating a slot on the outstanding command chain.
export async function lookup(
  v: Vault,
  node: Registration,
  original: { proof: string; hash: string },
  op: string,
  unlockWallet?: string,
) {
  const query = randomUUID(),
    now = Date.now(),
    pin = node.pin;
  const type = unlockWallet ? "mpc.wallet.unlock.read.v1" : lookupType;
  const proof = signCommand(v.identity, {
    env: pin.environment,
    instance: pin.instance_id,
    wallet: unlockWallet,
    type,
    operation: query,
    digest: hash(type + "\0", binary(original.proof, 8192)),
    sequence: 1,
    previous: zero,
    issued: now,
    expires: now + 60000,
  }).proof;
  const path = unlockWallet ? "/v1/admin/mpc-wallet-unlocks:read" : "/v1/admin/agent-bindings:installation";
  const out = await post(node, path, { body: original.proof, proof });
  if (
    out.query_id !== query ||
    out.operation_id !== op ||
    out.command_hash !== original.hash ||
    (out.phase !== "COMMITTED" && out.phase !== "UNOBSERVED")
  )
    throw Error("INSTALLATION_RESULT_MISMATCH");
  return out;
}

export async function deliver(v: Vault, d: Delivery): Promise<Receipt> {
  const node = readNode(v, d.node),
    pin = node.pin,
    scope = pin.environment + "/" + pin.instance_id;
  const id = "binding-command/" + scope + "/" + d.operation,
    intent = id + "/" + d.digest.toString("hex");
  const previous = v.get<{ intent: string; proof: string; hash: string; receipt?: Receipt }>(id);
  if (previous && previous.intent !== intent) throw Error("BINDING_COMMAND_CONFLICT");
  if (previous?.receipt) return previous.receipt;
  const priorResult = previous ? await lookup(v, node, previous, d.operation) : undefined;
  if (previous && priorResult) {
    const result = priorResult;
    if (result.phase === "UNOBSERVED" && result.original_expired === true) {
      releaseExpired(v, scope, previous.hash, result.head_sequence, result.head_hash, () => {
        v.set(id + "/expired/" + previous.hash, previous);
        v.set(id, null);
      });
      return deliver(v, d);
    }
  }
  const pending = reserve(v, scope, intent, (sequence, last) => {
    const now = Date.now();
    const expires = Math.min(now + 300000, d.validUntil ?? Infinity);
    if (expires <= now) throw Error("AGENT_PROOF_EXPIRED");
    const command = signCommand(v.identity, {
      env: pin.environment,
      instance: pin.instance_id,
      wallet: d.wallet,
      operation: d.operation,
      type: d.type,
      digest: d.digest,
      sequence,
      previous: Buffer.from(last, "hex"),
      issued: now,
      expires,
    });
    const packet = { ...command, body: d.body.toString("base64") };
    v.set(id, { ...packet, intent, delivery: d.policy });
    return packet;
  });

  let receipt: Receipt | undefined;
  // After a crash or timeout always inspect the exact original before another delivery.
  if (priorResult) {
    const result = priorResult;
    if (result.phase === "COMMITTED") {
      if (
        d.type.startsWith("instance.peer.") ||
        d.type === "policy.install.abort.v1" ||
        d.type === "policy.reserve.release.v1"
      )
        receipt = JSON.parse(binary(result.result, 1024 * 1024).toString());
      else receipt = result;
    }
  }
  if (!receipt) {
    receipt = await post(
      node,
      d.path,
      d.policy
        ? { operation_id: d.operation, ...d.policy, proof: pending.proof }
        : { body: pending.body, proof: pending.proof },
      d.method,
    );
    if (
      d.type.startsWith("instance.peer.") &&
      receipt.state !== (d.type.endsWith("binding.renew.prepare.v1") ? "RENEWING" : d.type.endsWith("binding.renew.commit.v1") ? "ACTIVE" : d.type.includes("reserve") ? "RESERVED" : "POLICY_INSTALLED")
    )
      throw Error("INSTALLATION_RESULT_MISMATCH");
  }
  const saved = receipt;
  acknowledge(v, scope, pending, () =>
    v.set(id, { ...pending, intent, delivery: d.policy, receipt: saved }),
  );
  return receipt;
}
