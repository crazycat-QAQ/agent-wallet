import { walletPassword,confirmCreationPassword } from "./password.js";
import { randomBytes, randomUUID } from "node:crypto";
import { readPassphrase } from "../identity/passphrase.js";
import { readNode, token } from "../nodes/registry.js";
import { acknowledge, releaseExpired, reserve } from "../nodes/sequence.js";
import { post } from "../nodes/transport.js";
import { binary, map } from "../protocol/binding.js";
import {
  managementRequest,
  operationLookup,
  operationReceipt,
  type RemoteAction,
} from "../protocol/remote-management.js";
import { encode, hash, fields, signCommand, zero } from "../protocol/wire.js";
import type { Vault } from "../state/vault.js";

type Packet = Awaited<ReturnType<typeof managementRequest>>;
type LocalOperation = {
  command: string;
  wallet: string;
  creation?: string;
  verification?: string;
  packageHash?: string;
  backupOperation?: string;
  version?: number;
  seconds?: number;
  destination?: string;
  packet: Packet;
  hash: string;
  expires: number;
  retired?: boolean;
  receipt?: Record<string, unknown>;
};
function action(op: string, r: Omit<LocalOperation, "packet" | "hash" | "expires">): RemoteAction {
  const wallet = r.wallet,
    version = r.version!,
    operation = op;
  switch (r.command) {
    case "create":
      return { action: "wallet.create", creation: r.creation!, operation };
    case "backup":
      return { action: "wallet.backup", wallet, version, operation, destination: r.destination };
    case "verify":
      return {
        action: "wallet.verify-backup",
        wallet,
        version,
        operation,
        creation: r.creation!,
        verification: r.verification!,
        packageHash: Buffer.from(r.packageHash!, "hex"),
      };
    case "unlock":
      return { action: "wallet.unlock", wallet, version, operation, seconds: r.seconds! };
    default:
      throw Error("USAGE");
  }
}
export async function localHD(v: Vault, cmd: string, op: string, o: Record<string, string>) {
  token(op);
  if (o["remember-a"] && cmd!=="create" || o["remember-b"]) throw Error("USAGE");
  const n = readNode(v, token(o.local)),
    pin = n.pin,
    scope = pin.environment + "/" + pin.instance_id,
    slot = "local-operation/" + scope + "/" + op;
  if (pin.role !== "local") throw Error("LOCAL_HD_REQUIRED");
  const head = () => v.get<{ sequence: number; hash: string }>("head/" + scope);
  let r = v.get<LocalOperation>(slot);
  if (cmd === "show") {
    const wallet = token(o.wallet);
    const raw = encode(
      fields(
        "agent-wallet/local-management-body/v1",
        1,
        "wallet.admin.read",
        pin.environment,
        pin.instance_id,
        wallet,
        op,
        "",
        "",
        0,
        0,
        "",
        Buffer.alloc(33),
        zero,
        zero,
        zero,
        "",
      ),
    );
    const now = Date.now();
    const { proof } = signCommand(v.identity, {
      env: pin.environment,
      instance: pin.instance_id,
      wallet,
      operation: op,
      type: "wallet.admin.snapshot.v1",
      digest: hash("agent-wallet/local-management-body/v1\0", raw),
      sequence: 1,
      previous: zero,
      issued: now,
      expires: now + 60000,
    });
    const view = await post(n, "/v1/admin/wallets/" + wallet + ":inspect", {
      body: raw.toString("base64"),
      proof,
    });
    if (view.operation_id !== op || (view.wallet as { wallet_id?: string })?.wallet_id !== wallet)
      throw Error("NODE_RESPONSE_INVALID");
    const state=view.wallet as {state?: string; creation_id?:string};
    if (state.state==="ACTIVE") {
      const creation=v.get<string>("local-creation/"+scope+"/"+wallet);
      if (creation) {
        const passwordCheck = await confirmCreationPassword(v, n, wallet, "pending-local-password/" + scope + "/" + creation);
        if (passwordCheck) return { ...view, password_check: passwordCheck };
      }
    }
    return view;
  }
  if (r && cmd !== "status") {
    if (
      cmd !== r.command ||
      (o.wallet !== undefined && o.wallet !== r.wallet) ||
      (o.creation !== undefined && o.creation !== r.creation) ||
      (o.verification !== undefined && o.verification !== r.verification) ||
      (o.seconds !== undefined && Number(o.seconds) !== r.seconds) ||
      (o["wallet-version"] !== undefined && Number(o["wallet-version"]) !== r.version) ||
      (o.destination !== undefined && o.destination !== r.destination) ||
      (o["backup-operation"] !== undefined && o["backup-operation"] !== r.backupOperation)
    )
      throw Error("LOCAL_OPERATION_CONFLICT");
  }
  if (!r) {
    if (cmd === "status") throw Error("UNKNOWN_LOCAL_OPERATION");
    const wallet = cmd === "create" ? "" : token(o.wallet);
    const details = {
      command: cmd,
      wallet,
      creation: cmd === "create" || cmd === "verify" ? token(o.creation) : undefined,
      version: wallet ? Number(o["wallet-version"]) : undefined,
      verification: cmd === "verify" ? token(o.verification) : undefined,
      seconds: cmd === "unlock" ? Number(o.seconds ?? 0) : undefined,
      destination: o.destination,
      backupOperation: cmd === "verify" ? token(o["backup-operation"]) : undefined,
    };
    const headBefore = head();
    if (!headBefore) throw Error("NODE_PROGRESS_REQUIRED");
    let pkg: Buffer | undefined, recovery: Buffer | undefined;
    const backupID = cmd === "verify" ? token(o["backup-operation"]) : op;
    if (cmd === "verify") {
      const backup = v.get<LocalOperation>("local-operation/" + scope + "/" + backupID);
      if (backup?.command !== "backup" || backup.wallet !== wallet) throw Error("MATCHING_BACKUP_REQUIRED");
      pkg = binary((backup.receipt?.result as { package?: string })?.package, 16 << 10);
    }
    const spec = { ...details, packageHash: pkg && hash("", pkg).toString("hex") };
    const q = action(op, spec);
    const password = cmd==="unlock" ? await walletPassword(v,n,wallet,o["password-a-fd"]) : await readPassphrase(
      o["password-a-fd"] === undefined ? undefined : Number(o["password-a-fd"]),
      "A wallet password: ",
    );
    try {
      if (cmd === "backup") recovery = randomBytes(32);
      if (cmd === "verify") {
        recovery = v.readRecoveryKey(pin, wallet, backupID);
        if (!recovery) throw Error("RECOVERY_KEY_REQUIRED");
      }
      const now = Date.now(),
        expires = now + 300000;
      const packet = await managementRequest(
        v.identity,
        pin,
        q,
        { password, recovery, encryptedPackage: pkg },
        {
          issued: now,
          expires,
          sequence: headBefore.sequence + 1,
          previous: Buffer.from(headBefore.hash, "hex"),
        },
      );
      const digest = hash(
        "agent-wallet/owner-command/v1",
        encode(map(binary(packet.proof, 8192)).get(1)),
      ).toString("hex");
      reserve(v, scope, slot, (sequence, last) => {
        if (sequence !== headBefore.sequence + 1 || last !== headBefore.hash || v.get(slot))
          throw Error("NODE_PROGRESS_CONFLICT");
        v.set(slot, { ...spec, packet, hash: digest, expires });
        if (cmd==="create" && o["remember-a"]) v.set("pending-local-password/"+scope+"/"+op,password.toString("base64"));
        if (cmd === "backup") v.saveRecoveryKey(pin, wallet, op, recovery!);
        return { body: packet.body, proof: packet.proof, hash: digest };
      });
    } finally {
      password.fill(0);
      recovery?.fill(0);
    }
    r = v.get<LocalOperation>(slot)!;
    if (
      !r ||
      r.command !== cmd ||
      r.wallet !== wallet ||
      r.creation !== spec.creation ||
      r.packageHash !== spec.packageHash ||
      r.version !== spec.version ||
      r.seconds !== spec.seconds ||
      r.verification !== spec.verification ||
      r.backupOperation !== spec.backupOperation ||
      r.destination !== spec.destination
    )
      throw Error("LOCAL_OPERATION_CONFLICT");
  }
  const q = action(op, r),
    raw = binary(r.packet.body, 8192),
    original = r;
  const query = randomUUID(),
    now = Date.now();
  const checkProgress = !r.receipt && !r.retired && now >= r.expires;
  const clock = { issued: now, expires: now + 60000 };
  const lookup = operationLookup(v.identity, pin, q, raw, query, clock, checkProgress);
  const reply = await post(n, "/v1/admin/operations:read", lookup);
  let receipt = operationReceipt(reply, pin, q, raw, query, checkProgress);
  if (receipt.phase === "UNOBSERVED") {
    const progress = receipt.progress as { observed_at_ms: number; head_sequence: string; head_hash: string } | undefined;
    if (progress && progress.observed_at_ms >= r.expires) {
      releaseExpired(v, scope, r.hash, progress.head_sequence, progress.head_hash, () => {
        v.set(slot, { ...original, retired: true });
      }, () => v.get<LocalOperation>(slot)?.retired === true);
      r.retired = true;
    }
    if (r.retired) {
      if (cmd !== "status") throw Error("LOCAL_OPERATION_EXPIRED_USE_NEW_ID");
      return { ...receipt, next_action: "use_new_operation_id" };
    }
  }
  if (
    cmd !== "status" &&
    (receipt.phase === "UNOBSERVED" || (receipt.phase === "ACCEPTED" && cmd !== "unlock")) &&
    now < r.expires
  ) {
    const path =
      q.action === "wallet.create"
        ? "/v1/admin/wallets:create"
        : "/v1/admin/wallets/" + r.wallet + ":" + q.action.slice(7);
    receipt = operationReceipt(await post(n, path, r.packet, "POST", r.wallet), pin, q, raw);
  }
  if (receipt.phase === "COMPLETED" || receipt.phase === "FAILED" || receipt.phase === "ACCEPTED") {
    acknowledge(
      v,
      scope,
      { ...r.packet, hash: r.hash, intent: slot },
      () => {
        const current = v.get<LocalOperation>(slot)!;
        if(current.command==="create" && receipt.phase==="COMPLETED") v.set("local-creation/"+scope+"/"+token((receipt.result as {wallet_id:string}).wallet_id),op);
        if (current.hash !== original.hash) throw Error("LOCAL_OPERATION_CONFLICT");
        if (current.receipt?.phase !== "COMPLETED" && current.receipt?.phase !== "FAILED")
          v.set(slot, { ...current, receipt });
      },
      () => !!v.get<LocalOperation>(slot)?.receipt,
    );
  }
  return receipt;
}
