import cbor from "cbor";
import type { KeyObject } from "node:crypto";
import { sealNodeInput } from "./node-input.js";
import { token, type Pin } from "../nodes/registry.js";
import { encode, fields, hash, signCommand, zero, type Command } from "./wire.js";

const management = "agent-wallet/local-management-body/v1";
const inputDomain = "agent-wallet/owner-management-input/v1";
export const lookupDomain = "agent-wallet/owner-operation-read/v1";
const placeholder = "0".repeat(64);
const maxPackageBytes = 16 << 10;

type Wallet = { wallet: string; version: number | bigint };
type PacketRef = { packageHash: Buffer };
type Action =
  | ({ action: "wallet.change-protector"; expectedWrapperVersion: number | bigint } & { wallet: string })
  | { action: "wallet.create"; creation: string }
  | ({ action: "wallet.backup"; destination?: string } & Wallet)
  | ({ action: "wallet.verify-backup"; creation: string; verification: string } & Wallet & PacketRef)
  | ({ action: "wallet.unlock"; seconds: number } & Wallet)
  | ({ action: "wallet.verify-stored" | "wallet.backup-health" } & Wallet & PacketRef)
  | ({ action: "mpc.verify-stored" | "mpc.backup-health"; config: Buffer } & Wallet & PacketRef);
export type RemoteAction = Action & { operation: string };
type Clock = Pick<Command, "issued" | "expires" | "credential">;
type Chain = Pick<Command, "sequence" | "previous"> & Clock;
type Input = { newPassword?: Buffer; password?: Buffer; recovery?: Buffer; encryptedPackage?: Buffer };

function check(ok: unknown): asserts ok {
  if (!ok) throw Error("INVALID_REMOTE_MANAGEMENT");
}
function digest32(value: Buffer) {
  check(Buffer.isBuffer(value) && value.length === 32 && !value.equals(zero));
  return value;
}
function version(value: number | bigint) {
  check(typeof value === "bigint" || Number.isSafeInteger(value));
  const n = BigInt(value);
  check(n >= 1n && n < 1n << 63n);
  return n;
}
function checkClock(c: Clock) {
  version(c.credential ?? 1);
  check(
    Number.isSafeInteger(c.issued) &&
      Number.isSafeInteger(c.expires) &&
      c.issued > 0 &&
      c.expires > c.issued &&
      c.expires - c.issued <= 300_000 &&
      c.expires <= 253402300799999,
  );
}
function health(q: RemoteAction) {
  return q.action === "wallet.backup-health" || q.action === "mpc.backup-health";
}

export function managementBytes(pin: Pin, q: RemoteAction, inputId: string) {
  check(
    [
      "wallet.change-protector",
      "wallet.create",
      "wallet.unlock",
      "wallet.backup",
      "wallet.verify-backup",
      "wallet.verify-stored",
      "wallet.backup-health",
      "mpc.verify-stored",
      "mpc.backup-health",
    ].includes(q.action),
  );
  check(pin.role === "local" || (pin.role === "policy" && (q.action.startsWith("mpc.") || q.action === "wallet.change-protector")));
  check(
    token(pin.environment).length <= 64 && (health(q) ? inputId === "" : /^[a-f0-9]{64}$/.test(inputId)),
  );
  const change = q.action === "wallet.change-protector";
  if (change) check(version(q.expectedWrapperVersion) < (1n << 63n) - 1n);
  const create = q.action === "wallet.create",
    first = q.action === "wallet.verify-backup";
  check(
    "wallet" in q === !create &&
      "expectedWrapperVersion" in q === change &&
      "version" in q === (!create && !change) &&
      "creation" in q === (create || first) &&
      "verification" in q === first &&
      "seconds" in q === (q.action === "wallet.unlock") &&
      "config" in q === q.action.startsWith("mpc.") &&
      "packageHash" in q === (first || health(q) || q.action.endsWith(".verify-stored")) &&
      (!("destination" in q) || q.action === "wallet.backup"),
  );
  const wallet = "wallet" in q ? token(q.wallet) : "";
  const creation = "creation" in q ? token(q.creation) : "";
  check(token(q.operation) !== creation);
  const seconds = q.action === "wallet.unlock" ? q.seconds : 0;
  check(Number.isSafeInteger(seconds) && seconds >= 0 && seconds <= 86400);
  const body = fields(
    management,
    1,
    q.action,
    pin.environment,
    token(pin.instance_id),
    wallet,
    q.operation,
    creation,
    inputId,
    change ? version(q.expectedWrapperVersion) : "version" in q ? version(q.version) : 0,
    seconds,
    "",
    Buffer.alloc(33),
    zero,
    zero,
    "packageHash" in q ? digest32(q.packageHash) : zero,
    "verification" in q ? token(q.verification) : "",
  );
  if ("config" in q) body.set(20, digest32(q.config));
  if (q.action === "wallet.backup" && q.destination) {
    check(q.destination === "local" || /^[a-f0-9]{64}$/.test(q.destination));
    body.set(21, q.destination);
  }
  return encode(body);
}

export function inputInfo(pin: Pin, draft: Buffer) {
  const recipient = Buffer.from(pin.recipient_id, "hex");
  check(
    pin.recipient_id ===
      hash(
        "agent-wallet/owner-recipient/x25519/v1\0",
        Buffer.from(pin.recipient_public_key, "base64"),
      ).toString("hex"),
  );
  check(
    Number.isInteger(pin.recipient_version) &&
      pin.recipient_version > 0 &&
      pin.recipient_version <= 0xffffffff,
  );
  return encode(
    fields(inputDomain, 1, pin.role, hash(management + "\0", draft), pin.recipient_version, recipient),
  );
}

export async function managementRequest(
  key: KeyObject,
  pin: Pin,
  q: RemoteAction,
  input: Input,
  chain: Chain,
) {
  checkClock(chain);
  if (health(q)) check(chain.sequence === 1);
  version(chain.sequence);
  check(chain.previous.length === 32 && (chain.sequence === 1) === chain.previous.equals(zero));
  check(Object.keys(input).every((k) => ["password", "newPassword", "recovery", "encryptedPackage"].includes(k)));
  const password = input.password ?? Buffer.alloc(0),
    recovery = input.recovery ?? Buffer.alloc(0);
  const change = q.action === "wallet.change-protector";
  if (change) {
    check(Buffer.isBuffer(input.newPassword) && input.newPassword.length >= 1 && input.newPassword.length <= 1024);
  } else check(input.newPassword === undefined);
  const needsPassword = [
    "wallet.change-protector",
    "wallet.create",
    "wallet.unlock",
    "wallet.backup",
    "wallet.verify-backup",
  ].includes(q.action);
  const needsRecovery = [
    "wallet.backup",
    "wallet.verify-backup",
    "wallet.verify-stored",
    "mpc.verify-stored",
  ].includes(q.action);
  check(needsPassword ? password.length > 0 && password.length <= 1024 : password.length === 0);
  check(recovery.length === (needsRecovery ? 32 : 0));
  if (q.action === "wallet.verify-backup") {
    check(
      input.encryptedPackage?.length &&
        input.encryptedPackage.length <= maxPackageBytes &&
        hash("", input.encryptedPackage).equals(q.packageHash),
    );
  } else check(input.encryptedPackage === undefined);

  let sealed: Buffer | undefined;
  if (!health(q)) {
    const info = inputInfo(pin, managementBytes(pin, q, placeholder));
    sealed = await sealNodeInput(pin, info, password, input.newPassword ?? recovery);
  }
  const raw = managementBytes(pin, q, sealed ? hash("", sealed).toString("hex") : "");
  const { proof } = signCommand(key, {
    ...chain,
    env: pin.environment,
    instance: pin.instance_id,
    wallet: "wallet" in q ? q.wallet : undefined,
    operation: q.operation,
    type: health(q) ? q.action + ".v1" : q.action + ".sealed.v1",
    digest: hash(management + "\0", raw),
  });
  return {
    body: raw.toString("base64"),
    proof,
    ...(sealed && { sealed_input: sealed.toString("base64") }),
    ...(input.encryptedPackage && { package: input.encryptedPackage.toString("base64") }),
  };
}

function checkOriginal(pin: Pin, q: RemoteAction, originalBody: Buffer) {
  check(!health(q));
  // The only variable field is the original ciphertext commitment. Verify the complete public body.
  check(originalBody.length > 0 && originalBody.length <= 8192);
  const decoded = cbor.decodeFirstSync(originalBody, {
    preferMap: true,
    preventDuplicateKeys: true,
    max_depth: 4,
  });
  check(decoded instanceof Map && typeof decoded.get(9) === "string");
  const commitment = decoded.get(9);
  check(managementBytes(pin, q, commitment).equals(originalBody));
}

// A fresh read proof can be issued while the original command-chain slot is still pending.
export function operationLookup(
  key: KeyObject,
  pin: Pin,
  q: RemoteAction,
  originalBody: Buffer,
  query: string,
  clock: Clock,
  includeProgress = false,
) {
  checkClock(clock);
  check(token(query) !== q.operation);
  checkOriginal(pin, q, originalBody);
  const request = fields(lookupDomain, 1, pin.role, query, originalBody);
  if (includeProgress) request.set(6, true);
  const body = encode(request);
  const { proof } = signCommand(key, {
    ...clock,
    env: pin.environment,
    instance: pin.instance_id,
    wallet: "wallet" in q ? q.wallet : undefined,
    operation: query,
    sequence: 1,
    previous: zero,
    type: "owner.operation.read.v1",
    digest: hash(lookupDomain + "\0", body),
  });
  return { body: body.toString("base64"), proof };
}

function object(value: unknown, keys: string[]): Record<string, unknown> {
  check(
    value !== null &&
      typeof value === "object" &&
      Object.keys(value).length === keys.length &&
      keys.every((k) => Object.hasOwn(value, k)),
  );
  return value as Record<string, unknown>;
}

// For a direct write reply, the correlation ID is the operation itself.
export function operationReceipt(
  value: unknown,
  pin: Pin,
  q: RemoteAction,
  originalBody: Buffer,
  query = q.operation,
  includeProgress = false,
) {
  token(query);
  checkOriginal(pin, q, originalBody);
  const hasProgress = includeProgress && (value as { phase?: unknown } | null)?.phase === "UNOBSERVED";
  const receipt = object(value, [
    "version",
    "environment",
    "instance_id",
    "role",
    "query_id",
    "operation_id",
    "body_hash",
    "phase",
    "result",
    ...(hasProgress ? ["progress"] : []),
  ]);
  if (hasProgress) {
    const p = object(receipt.progress, ["observed_at_ms", "head_sequence", "head_hash"]);
    check(
      Number.isSafeInteger(p.observed_at_ms) && Number(p.observed_at_ms) >= 0 &&
        typeof p.head_sequence === "string" && /^(0|[1-9][0-9]{0,19})$/.test(p.head_sequence) &&
        typeof p.head_hash === "string" && /^[a-f0-9]{64}$/.test(p.head_hash),
    );
  }
  check(
    receipt.version === 1 &&
      receipt.environment === pin.environment &&
      receipt.instance_id === pin.instance_id &&
      receipt.role === pin.role &&
      receipt.query_id === query &&
      receipt.operation_id === q.operation &&
      receipt.body_hash === hash(management + "\0", originalBody).toString("hex"),
  );
  if (receipt.phase === "UNOBSERVED" || receipt.phase === "ACCEPTED") {
    check(receipt.result === null);
    return receipt;
  }
  if (receipt.phase === "FAILED") {
    const failure = object(receipt.result, ["code"]);
    check(typeof failure.code === "string" && /^[A-Z][A-Z0-9_]{0,63}$/.test(failure.code));
    return receipt;
  }
  check(receipt.phase === "COMPLETED");
  let result: Record<string, unknown>;
  switch (q.action) {
    case "wallet.change-protector": {
      result = object(receipt.result, ["wallet_id", "applied_version", "current_version", "cleanup"]);
      const current = result.current_version, applied = version(q.expectedWrapperVersion) + 1n;
      check(result.applied_version === applied.toString() &&
        typeof current === "string" && /^[1-9][0-9]{0,18}$/.test(current) &&
        BigInt(current) >= applied && BigInt(current) < 1n << 63n &&
        ["PENDING", "COMPLETE"].some((state) => state === result.cleanup));
      break;
    }
    case "wallet.create":
      result = object(receipt.result, ["wallet_id", "creation_id"]);
      token(result.wallet_id);
      check(result.creation_id === q.creation);
      break;
    case "wallet.backup": {
      result = object(receipt.result, ["wallet_id", "package_hash", "package"]);
      check(
        typeof result.package === "string" &&
          result.package.length > 0 &&
          result.package.length <= 4 * Math.ceil(maxPackageBytes / 3),
      );
      const pkg = Buffer.from(result.package, "base64");
      check(
        pkg.length <= maxPackageBytes &&
          pkg.toString("base64") === result.package &&
          hash("", pkg).toString("hex") === result.package_hash,
      );
      break;
    }
    case "wallet.verify-backup":
      result = object(receipt.result, ["wallet_id", "creation_id", "verification_id", "package_hash"]);
      check(
        result.creation_id === q.creation &&
          result.verification_id === q.verification &&
          result.package_hash === q.packageHash.toString("hex"),
      );
      break;
    case "wallet.unlock":
      result = object(receipt.result, ["wallet_id", "lease_issued"]);
      check(result.lease_issued === true);
      break;
    case "wallet.verify-stored":
    case "mpc.verify-stored":
      result = object(receipt.result, ["wallet_id", "package_hash", "config_id", "state", "checked_at"]);
      check(
        result.package_hash === q.packageHash.toString("hex") &&
          result.config_id === ("config" in q ? q.config.toString("hex") : "") &&
          ["VERIFIED", "MISSING", "VERIFY_FAILED", "UNAVAILABLE"].some((s) => s === result.state) &&
          typeof result.checked_at === "number" &&
          Number.isSafeInteger(result.checked_at) &&
          result.checked_at > 0,
      );
      break;
    default:
      throw Error("INVALID_REMOTE_MANAGEMENT");
  }
  if ("wallet" in q) check(result.wallet_id === q.wallet);
  return receipt;
}
