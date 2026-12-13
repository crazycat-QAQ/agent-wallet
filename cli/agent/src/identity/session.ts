import { spawn, spawnSync } from "node:child_process";
import { createHash, createPublicKey, sign, verify, type KeyObject } from "node:crypto";
import { fileURLToPath } from "node:url";
import { callSession } from "./session-io.js";
import { publicIdentity } from "./envelope.js";
import { readPassphrase } from "./passphrase.js";
import { options } from "../commands/signed.js";
const helper = fileURLToPath(new URL("./session-process.js", import.meta.url));
export async function sessionKey(serialized: string) {
  const metadata = JSON.parse(serialized);
  const state = await callSession({ action: "public" });
  if (state.public_key !== metadata.public_key || state.key_id !== metadata.key_id)
    throw Error("IDENTITY_INVALID");
  return createPublicKey({
    format: "jwk",
    key: { kty: "OKP", crv: "Ed25519", x: Buffer.from(metadata.public_key, "hex").toString("base64url") },
  });
}
export function signDomain(key: KeyObject, domain: string, body: Buffer) {
  const hash = createHash("sha256").update(domain).update(body).digest();
  if (key.type === "private") return sign(null, hash, key);
  const request = { action: "sign", key_id: publicIdentity(key).key_id, domain, body: body.toString("base64") };
  const res = spawnSync(process.execPath, [helper, "client"], {
    input: JSON.stringify(request),
    timeout: 5000,
    maxBuffer: 4096,
  });
  if (res.status !== 0) throw Error("UNLOCK_REQUIRED");
  const sig = Buffer.from(res.stdout.toString(), "base64");
  if (sig.length !== 64 || !verify(null, hash, key, sig)) throw Error("UNLOCK_REQUIRED");
  return sig;
}
export async function unlockSession(args: string[]) {
  // Never silently turn a caller's time-limited unlock into a persistent one.
  const opts = options(args, []);
  const fd = opts.get("--passphrase-fd");
  if (fd !== undefined && !/^\d+$/.test(fd)) throw Error("USAGE");
  const password = await readPassphrase(fd === undefined ? undefined : Number(fd));
  const child = spawn(process.execPath, [helper, "serve"], {
    detached: true,
    stdio: ["pipe", "pipe", "ignore"],
  });
  return new Promise<Record<string, unknown>>((resolve, reject) => {
    const timer = setTimeout(() => {
      child.kill();
      reject(Error("UNLOCK_REQUIRED"));
    }, 10000);
    child.stdin.on("error", () => password.fill(0));
    child.stdin.end(password, () => password.fill(0));
    let result = "";
    child.stdout.on("data", (b) => {
      result += b;
    });
    child.once("error", () => {
      clearTimeout(timer);
      reject(Error("UNLOCK_REQUIRED"));
    });
    child.stdout.once("end", () => {
      clearTimeout(timer);
      child.unref();
      try {
        const reply = JSON.parse(result);
        if (reply.error) throw Error(reply.error);
        resolve(reply);
      } catch (e) {
        reject(e);
      }
    });
  });
}
export async function lockSession() {
  return callSession({ action: "lock" });
}
