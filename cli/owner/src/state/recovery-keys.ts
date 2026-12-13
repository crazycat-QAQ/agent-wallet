import { createCipheriv, createDecipheriv, randomBytes, randomUUID, scryptSync, sign, verify } from "node:crypto";
import { closeSync, constants, fstatSync, fsyncSync, linkSync, lstatSync, openSync, readFileSync, unlinkSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import cbor from "cbor";
import { token } from "../nodes/registry.js";
import { encode, hash } from "../protocol/wire.js";
import { keyId, publicKey, type Vault } from "./vault.js";

const domain = "wallet-owner/recovery-keys/v1\0";
const magic = Buffer.from(domain);
const maxSize = 16 * 1024 * 1024;
type Entry = [string, Buffer];

function scope(name: string) {
  const parts = name.split("/");
  if (parts.length !== 5 || parts[0] !== "recovery-key" || parts[1].length > 64) throw Error("INVALID_RECOVERY_ARCHIVE");
  const [, environment, instance_id, wallet, operation] = parts.map(token);
  return { node: { environment, instance_id }, wallet, operation };
}

function derive(pass: Buffer, salt: Buffer) {
  return scryptSync(pass, salt, 32, {N:131072, r:8, p:1, maxmem:256*1024*1024});
}

// Keep scope and key bytes inside the encrypted body. A file password alone must
// not allow minting replacement keys for an existing Owner.
function snapshot(v: Vault, pass: Buffer) {
  const entries: Entry[] = [];
  try {
    v.transaction(() => {
      v.assertCurrentSigner();
      for (const name of v.namesUnder("recovery-key/")) {
        const {node, wallet, operation} = scope(name);
        const secret = v.readRecoveryKey(node, wallet, operation);
        if (!secret || secret.length !== 32) throw Error("INVALID_RECOVERY_KEY");
        entries.push([name, secret]);
      }
    });
    if (!entries.length) throw Error("NO_RECOVERY_KEYS");
    const body = encode([keyId(publicKey(v.identity)), entries],
      maxSize-magic.length-44-64,"RECOVERY_ARCHIVE_TOO_LARGE");
    try {
      const signature = sign(null, hash(domain, body), v.identity);
      const salt = randomBytes(16), iv = randomBytes(12), key = derive(pass, salt);
      try {
        const cipher = createCipheriv("aes-256-gcm", key, iv);
        cipher.setAAD(magic);
        const data = Buffer.concat([cipher.update(signature), cipher.update(body), cipher.final()]);
        const archive = Buffer.concat([magic, salt, iv, cipher.getAuthTag(), data]);
        if (archive.length > maxSize) throw Error("RECOVERY_ARCHIVE_TOO_LARGE");
        return {archive, count:entries.length};
      } finally { key.fill(0); }
    } finally { body.fill(0); }
  } finally { for (const [,raw] of entries) raw.fill(0); }
}

function publish(path: string, bytes: Buffer) {
  const stage = join(dirname(path), ".recovery-keys-" + randomUUID());
  const fd = openSync(stage, "wx", 0o600);
  try {
    try { writeFileSync(fd, bytes); fsyncSync(fd); } finally { closeSync(fd); }
    linkSync(stage, path);
    const parent = openSync(dirname(path), "r");
    try { fsyncSync(parent); } finally { closeSync(parent); }
  } finally { unlinkSync(stage); }
}

function readArchive(path: string) {
  const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const st = fstatSync(fd);
    if (!st.isFile() || st.size > maxSize) throw Error("INVALID_RECOVERY_ARCHIVE");
    return readFileSync(fd);
  } finally { closeSync(fd); }
}

function unpack(v: Vault, archive: Buffer, pass: Buffer): Entry[] {
  const i = magic.length;
  if (archive.length <= i + 44 + 64 || !archive.subarray(0,i).equals(magic)) throw Error("INVALID_RECOVERY_ARCHIVE");
  const key = derive(pass, archive.subarray(i, i+16));
  let plain: Buffer | undefined;
  try {
    const cipher = createDecipheriv("aes-256-gcm", key, archive.subarray(i+16, i+28));
    cipher.setAAD(magic);
    cipher.setAuthTag(archive.subarray(i+28, i+44));
    plain = cipher.update(archive.subarray(i+44));
    cipher.final();
    const body = plain.subarray(64);
    if (!verify(null, hash(domain, body), v.identity, plain.subarray(0,64))) throw Error("RECOVERY_ARCHIVE_OWNER_MISMATCH");
    const doc = cbor.decodeFirstSync(body, {preferMap:true, preventDuplicateKeys:true, max_depth:5});
    if (!Array.isArray(doc) || doc.length !== 2 || !Buffer.isBuffer(doc[0]) ||
        !doc[0].equals(keyId(publicKey(v.identity))) || !Array.isArray(doc[1]) || !doc[1].length) throw Error();
    const seen = new Set<string>();
    for (const entry of doc[1]) {
      if (!Array.isArray(entry) || entry.length !== 2 || typeof entry[0] !== "string" ||
          seen.has(entry[0]) || !Buffer.isBuffer(entry[1]) || entry[1].length !== 32) throw Error();
      scope(entry[0]);
      seen.add(entry[0]);
    }
    // CBOR buffers may share the plaintext allocation.
    return doc[1].map(([name, raw]:Entry) => [name, Buffer.from(raw)]);
  } catch (e) {
    if (e instanceof Error && e.message === "RECOVERY_ARCHIVE_OWNER_MISMATCH") throw e;
    throw Error("INVALID_RECOVERY_ARCHIVE");
  } finally { key.fill(0); plain?.fill(0); }
}

export function recoveryKeys(v: Vault, action: string, file: string, pass: Buffer) {
  const path = resolve(file);
  const digest = (b:Buffer) => hash("", b).toString("hex");
  if (action === "export") {
    if (lstatSync(path, {throwIfNoEntry:false})) throw Error("RECOVERY_ARCHIVE_EXISTS");
    const {archive, count} = snapshot(v, pass);
    publish(path, archive);
    return {state:"RECOVERY_KEYS_EXPORTED", count, digest:digest(archive)};
  }
  if (action !== "import" && action !== "check") throw Error("USAGE");
  const archive = readArchive(path), entries = unpack(v, archive, pass);
  try {
    return v.transaction(() => {
      v.assertCurrentSigner();
      const other = new Set(v.namesUnder("recovery-key/"));
      let missing = 0;
      for (const [name, raw] of entries) {
        const {node, wallet, operation} = scope(name);
        const current = v.readRecoveryKey(node, wallet, operation);
        try {
          if (current && !current.equals(raw)) throw Error("RECOVERY_KEY_CONFLICT");
          if (!current) {
            missing++;
            if (action === "import") v.saveRecoveryKey(node, wallet, operation, raw);
          }
          other.delete(name);
        } finally { current?.fill(0); }
      }
      return {state:action === "check" ? "RECOVERY_KEYS_CHECKED" : "RECOVERY_KEYS_IMPORTED",
        count:entries.length, digest:digest(archive), not_in_archive:other.size,
        ...(action === "check" ? {missing_locally:missing} : {imported:missing})};
    });
  } finally { for (const [,raw] of entries) raw.fill(0); }
}
