import cbor from "cbor";
import { createPublicKey, verify } from "node:crypto";
import type { Pin } from "../nodes/registry.js";
import { keyId } from "../state/vault.js";
import { encode, fields, hash } from "../protocol/wire.js";
import type { Task } from "./tasks.js";

const deviceDomain = "agent-wallet/device-envelope/v1";
const recordDomain = "agent-wallet/peer-control-record/v1";
export const ownerProofHash = (proof: string) =>
  hash(
    "agent-wallet/authenticated-proof/v1\0agent-wallet/owner-command/v1\0",
    Buffer.from(proof, "base64"),
  );
function requireEvidence(condition: unknown): asserts condition {
  if (!condition) throw Error("INVALID_NODE_EVIDENCE");
}
function bytes(value: unknown) {
  requireEvidence(typeof value === "string" && value.length > 0);
  const raw = Buffer.from(value, "base64");
  requireEvidence(raw.toString("base64") === value);
  return raw;
}
export function decodeMap(raw: Buffer) {
  const m = cbor.decodeFirstSync(raw, { preferMap: true, preventDuplicateKeys: true, max_depth: 24 });
  requireEvidence(m instanceof Map && encode(m).equals(raw));
  return m;
}
function hexArray(value: unknown, length: number) {
  requireEvidence(
    Array.isArray(value) &&
      value.length === length &&
      value.every((n) => Number.isInteger(n) && n >= 0 && n <= 255) &&
      value.some((n) => n !== 0),
  );
  return Buffer.from(value).toString("hex");
}
export type View = {
  phase: string;
  creation_state?: string;
  active_config_id?: string;
  creation_receipt_hash?: string;
  binding_cursor: number;
  mpc_cursor: number;
  binding_events?: unknown[];
  mpc_events?: unknown[];
};
export type Commit = {
  session: string;
  descriptor: string;
  config: string;
  root: string;
  chain: string;
  backup: string;
};
export function verifyRecord(
  receipt: unknown,
  pin: Pin,
  other: Pin,
  task: Pick<Task,"id"|"wallet"> & {pair:{id:string}},
  action: string,
  operation: string,
  source: Buffer,
  expected?: {kind:string;state:string;id:string;version:number},
) {
  const wire = JSON.parse(bytes(receipt).toString());
  const raw = bytes(wire.body),
    record = decodeMap(raw),
    env = decodeMap(bytes(wire.proof));
  const msg = env.get(1),
    header = msg.get(1),
    replay = msg.get(5),
    request = msg.get(6);
  const pub = Buffer.from(pin.device_public_key, "base64");
  const publicKey = createPublicKey({
    key: Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), pub]),
    format: "der",
    type: "spki",
  });
  const creation = action === "task.receipt";
  const renewal = action === "wallet.binding.renew.prepare" || action === "wallet.binding.renew.commit";
  const kind = renewal ? "WALLET_BINDING" : creation ? "TASK_CREATION" : "PAIR_RUNTIME";
  const state = renewal ? (action.endsWith("prepare") ? "RENEWING" : "ACTIVE") : creation
    ? "CREATE_COMMITTED"
    : action === "task.events"
      ? "TASK_EVENTS"
      : "TASK_STATUS";
  const digest = hash(recordDomain + "\0", raw);
  requireEvidence(
    record.size === 13 &&
      record.get(1) === recordDomain &&
      record.get(2) === 1 &&
      record.get(3) === pin.instance_id &&
      record.get(4) === pin.environment &&
      record.get(5) === task.pair.id &&
      record.get(6) === (expected?.kind ?? kind) &&
      record.get(7) === (expected?.id ?? (renewal ? task.wallet : task.id)) &&
      (expected ? record.get(8)===expected.version : renewal ? Number.isSafeInteger(record.get(8)) && record.get(8) > 1 : record.get(8) === (creation ? (pin.role === "local" ? 3 : 2) : 1)) &&
      record.get(10) === (expected?.state ?? state) &&
      source.equals(record.get(12)),
  );
  const expectedHeader = fields(
    1,
    deviceDomain,
    pin.environment,
    fields("instance", other.instance_id, ""),
    "ed25519",
    keyId(pub),
    pin.device_version,
    "peer.control.record.v1",
    digest,
  );
  requireEvidence(
    encode(expectedHeader).equals(encode(header)) &&
      msg.get(2) === pin.instance_id &&
      msg.get(3) === pin.device_id &&
      msg.get(4) === pin.role &&
      replay.get(3) === record.get(8) &&
      replay.get(4) === record.get(13) &&
      request.get(1) === operation &&
      request.get(2) === source.toString("hex") &&
      verify(null, hash(deviceDomain, encode(msg)), publicKey, env.get(2)),
  );
  return { payload: JSON.parse(record.get(11).toString()), digest: digest.toString("hex"), state };
}
export function readView(result: ReturnType<typeof verifyRecord>, task: Task, pin: Pin): View {
  const payload = result.payload;
  requireEvidence(
    payload.hash === task.digest && payload.state === result.state && payload.version === 1,
  );
  const view = JSON.parse(bytes(payload.payload).toString());
  requireEvidence(
    view.task_id === task.id &&
      view.task_type === task.kind &&
      view.instance === pin.instance_id &&
      view.owner_proof_hash === ownerProofHash(task.proof).toString("hex") &&
      typeof view.phase === "string" &&
      [view.binding_cursor, view.mpc_cursor].every((x) => Number.isSafeInteger(x) && x >= 0),
  );
  return view;
}
export function readCommit(result: ReturnType<typeof verifyRecord>, view: View): Commit {
  const { SessionID, Descriptor, Material } = result.payload;
  const config = hexArray(Material.Config, 32);
  requireEvidence(
    view.creation_state === "CREATE_COMMITTED" &&
      result.digest === view.creation_receipt_hash &&
      config === view.active_config_id &&
      /^[a-f0-9]{64}$/.test(SessionID) &&
      JSON.stringify(Material.Public.Parties) === JSON.stringify(["a", "b"]),
  );
  return {
    session: SessionID,
    descriptor: hexArray(Descriptor, 32),
    config,
    root: hexArray(Material.Public.Root, 33),
    chain: hexArray(Material.Public.Chain, 32),
    backup: hexArray(Material.Backup, 32),
  };
}
