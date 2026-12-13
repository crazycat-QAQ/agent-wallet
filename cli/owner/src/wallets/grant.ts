import { randomBytes, createHash } from "node:crypto";
import { sealNodeInput } from "../protocol/node-input.js";
import { fields, encode, hash, zero } from "../protocol/wire.js";
import { keyId } from "../state/vault.js";
import type { Pin } from "../nodes/registry.js";

const pairDomain = "agent-wallet/pairing-authorization/v1";
const instanceDomain = "agent-wallet/instance-peer-binding/v1";
const walletDomain = "agent-wallet/wallet-peer-binding/v1";
const taskDomain = "agent-wallet/owner-wallet-task/v1";
const sealedDomain = "agent-wallet/owner-wallet-task/sealed/v1";
const sha = (value: Buffer) => createHash("sha256").update(value).digest();
export type Kind = "WALLET_CREATE" | "WALLET_BIND" | "KEYGEN";
export type Pair = { id: string; wire: string };
export type Binding = { keyRef: string; wire: string; expires: number };
export function device(pin: Pin) {
  const raw = Buffer.from(pin.device_public_key, "base64");
  return fields(pin.instance_id, pin.device_id, pin.role, raw, keyId(raw), pin.device_version);
}
export function newPair(a: Pin, b: Pin, issued: number, expires: number): Pair {
  const id = randomBytes(32).toString("hex");
  return {
    id,
    wire: encode(
      fields(pairDomain, 1, a.environment, id, device(a), device(b), issued, expires),
    ).toString("base64"),
  };
}
export function newBinding(
  a: Pin,
  b: Pin,
  pair: Pair,
  wallet: string,
  keyRef: string,
  issued: number,
  expires: number,
): Binding {
  const da = device(a),
    db = device(b);
  const pairHash = hash(pairDomain + "\0", Buffer.from(pair.wire, "base64"));
  const instance = encode(fields(instanceDomain, 1, a.environment, pair.id, da, db, pairHash, 1, zero));
  const wire = encode(
    fields(
      walletDomain,
      1,
      a.environment,
      wallet,
      keyRef,
      hash(instanceDomain + "\0", instance),
      da,
      db,
      "a",
      "b",
      ["a", "b"],
      "mpc/taurus-cmp/v1",
      1,
      1,
      zero,
      issued,
      expires,
    ),
  );
  return { keyRef, expires, wire: wire.toString("base64") };
}
export type Secrets = { password: Buffer; recovery: Buffer };
function field(data: Buffer) {
  const size = Buffer.alloc(2);
  size.writeUInt16BE(data.length);
  return Buffer.concat([size, data]);
}
async function seal(
  pin: Pin,
  wallet: string,
  keyRef: string,
  id: string,
  draft: Buffer,
  secrets: Secrets,
) {
  if (!secrets.password.length || secrets.password.length > 1024 || secrets.recovery.length !== 32)
    throw Error("INVALID_SECRET_INPUT");
  const recipient = Buffer.from(pin.recipient_id, "hex");
  const ref = hash("agent-wallet/mpc-recovery-id/v1\0", secrets.recovery).toString("hex");
  const version = Buffer.alloc(4);
  version.writeUInt32BE(pin.recipient_version);
  const info = Buffer.concat([
    Buffer.from("agent-wallet/owner-input-hpke/v1\0"),
    ...["submit", pin.environment, pin.instance_id, pin.role, wallet, keyRef, id, "raw32", ref].map(
      (x) => field(Buffer.from(x)),
    ),
    draft,
    version,
    recipient,
  ]);
  const box = await sealNodeInput(pin, info, secrets.password, secrets.recovery);
  return {
    box: box.toString("base64"),
    declaration: [pin.recipient_version, recipient, "raw32", ref, sha(box)],
  };
}
export async function buildGrant(
  pins: [Pin, Pin],
  pair: Pair,
  binding: Binding,
  wallet: string,
  id: string,
  kind: Kind,
  establish: boolean,
  issued: number,
  expires: number,
  secrets: Secrets[],
  destinations?: [string, string],
) {
  const body = fields(
    taskDomain,
    id,
    kind,
    establish,
    kind !== "WALLET_BIND",
    Buffer.from(pair.wire, "base64"),
    Buffer.from(binding.wire, "base64"),
    issued,
    expires,
  );
  if (destinations) body.set(12, destinations);
  const draft = hash(taskDomain + "\0", encode(body));
  if (kind === "WALLET_BIND")
    return { wire: encode(body), digest: draft, boxes: ["", ""], type: "wallet.task.v1" };
  const deliveries = await Promise.all(
    pins.map((pin, i) => seal(pin, wallet, binding.keyRef, id, draft, secrets[i])),
  );
  body.set(1, sealedDomain);
  body.set(
    11,
    deliveries.map((x) => x.declaration),
  );
  const wire = encode(body);
  return {
    wire,
    digest: hash(sealedDomain + "\0", wire),
    boxes: deliveries.map((x) => x.box),
    type: "wallet.task.sealed.v1",
  };
}
