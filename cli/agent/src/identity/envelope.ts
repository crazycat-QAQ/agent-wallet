import {
  createCipheriv, createDecipheriv, createHash, createPrivateKey, createPublicKey,
  generateKeyPairSync, randomBytes, scryptSync, type KeyObject,
} from "node:crypto";
import { record } from "../state/config.js";

export function publicIdentity(privateKey: KeyObject) {
  if (privateKey.asymmetricKeyType !== "ed25519") throw new Error("IDENTITY_INVALID");
  const jwk = (privateKey.type==="public"?privateKey:createPublicKey(privateKey)).export({ format: "jwk" });
  const raw = Buffer.from(jwk.x!, "base64url");
  const keyId = createHash("sha256").update("agent-wallet/ed25519-key-id/v1\0").update(raw).digest("hex");
  return { public_key: raw.toString("hex"), key_id: keyId };
}

const N = 131072;
const r = 8;
const p = 1;
type Metadata = ReturnType<typeof publicIdentity> & { salt: string; iv: string };
function associatedData(m: Metadata): Buffer {
  return Buffer.from(JSON.stringify(["agent-wallet/agent-identity", 1, "scrypt", N, r, p, m.salt,
    "aes-256-gcm", m.iv, m.public_key, m.key_id]), "utf8");
}

function derive(passphrase: Buffer, salt: string) {
  return scryptSync(passphrase, Buffer.from(salt, "hex"), 32, { N, r, p, maxmem: 256 * 1024 * 1024 });
}

export function createEnvelope(passphrase: Buffer) {
  const { privateKey } = generateKeyPairSync("ed25519");
  const identity = publicIdentity(privateKey);
  const salt = randomBytes(16).toString("hex");
  const iv = randomBytes(12).toString("hex");
  const metadata = { ...identity, salt, iv };
  const key = derive(passphrase, salt);
  const plain = privateKey.export({ format: "der", type: "pkcs8" });
  try {
    const cipher = createCipheriv("aes-256-gcm", key, Buffer.from(iv, "hex"));
    cipher.setAAD(associatedData(metadata));
    const ciphertext = Buffer.concat([cipher.update(plain), cipher.final()]).toString("hex");
    const envelope = { version: 1, kdf: "scrypt", N, r, p, cipher: "aes-256-gcm", ...metadata,
      ciphertext, tag: cipher.getAuthTag().toString("hex") };
    return { identity, serialized: JSON.stringify(envelope) };
  } finally {
    key.fill(0);
    plain.fill(0);
  }
}

function hex(value: unknown, bytes: number): value is string {
  return typeof value === "string" && value.length === bytes * 2 && /^[a-f0-9]+$/.test(value);
}

function parseEnvelope(serialized: string) {
  let value: unknown;
  try { value = JSON.parse(serialized); } catch { throw new Error("IDENTITY_INVALID"); }
  if (!record(value) || Object.keys(value).length !== 12 || value.version !== 1 || value.kdf !== "scrypt" ||
      value.N !== N || value.r !== r || value.p !== p || value.cipher !== "aes-256-gcm" ||
      !hex(value.public_key, 32) || !hex(value.key_id, 32) || !hex(value.salt, 16) ||
      !hex(value.iv, 12) || !hex(value.tag, 16) || !hex(value.ciphertext, 48)) throw new Error("IDENTITY_INVALID");
  return { public_key: value.public_key, key_id: value.key_id, salt: value.salt, iv: value.iv,
    tag: value.tag, ciphertext: value.ciphertext };
}

// A local consistency check for registration. Only decryption or a signature proves possession.
export function envelopeKeyId(serialized: string) {
  const value = parseEnvelope(serialized);
  const key = createPublicKey({ format: "jwk", key: {
    kty: "OKP", crv: "Ed25519", x: Buffer.from(value.public_key, "hex").toString("base64url"),
  } });
  if (publicIdentity(key).key_id !== value.key_id) throw Error("IDENTITY_INVALID");
  return value.key_id;
}

export function unlockSigningKey(serialized: string, passphrase: Buffer) {
  const value = parseEnvelope(serialized);
  const key = derive(passphrase, value.salt);
  let candidate: Buffer | undefined;
  try {
    const decipher = createDecipheriv("aes-256-gcm", key, Buffer.from(value.iv, "hex"));
    decipher.setAAD(associatedData({ public_key: value.public_key, key_id: value.key_id, salt: value.salt, iv: value.iv }));
    decipher.setAuthTag(Buffer.from(value.tag, "hex"));
    candidate = decipher.update(Buffer.from(value.ciphertext,"hex"));
    decipher.final();
    const privateKey = createPrivateKey({ key: candidate, format: "der", type: "pkcs8" });
    const identity = publicIdentity(privateKey);
    if (identity.public_key !== value.public_key || identity.key_id !== value.key_id) throw new Error();
    return privateKey;
  } catch {
    throw new Error("IDENTITY_UNLOCK_FAILED");
  } finally {
    key.fill(0);
    candidate?.fill(0);
  }
}

export function unlockEnvelope(serialized: string, passphrase: Buffer) {
  return publicIdentity(unlockSigningKey(serialized, passphrase));
}
