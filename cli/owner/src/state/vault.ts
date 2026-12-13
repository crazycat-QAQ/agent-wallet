import { DatabaseSync } from "node:sqlite";
import { createCipheriv, createDecipheriv, createHash, createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes, scryptSync, type KeyObject } from "node:crypto";
import { mkdirSync, lstatSync } from "node:fs";
import { homedir } from "node:os";
import { join, isAbsolute } from "node:path";

export function ownerDirectory(kind: "config" | "data") {
  const xdg = process.env[kind === "config" ? "XDG_CONFIG_HOME" : "XDG_DATA_HOME"];
  const base = xdg && isAbsolute(xdg) ? xdg : join(homedir(), kind === "config" ? ".config" : ".local/share");
  const dir = join(base, "wallet-owner");
  mkdirSync(dir, {recursive:true, mode:0o700});
  const st = lstatSync(dir);
  if (!st.isDirectory() || st.uid !== process.getuid?.() || (st.mode & 0o077)) throw Error("UNSAFE_OWNER_DIRECTORY");
  return dir;
}
export function keyId(raw: Buffer) {
  return createHash("sha256").update("agent-wallet/ed25519-key-id/v1\0").update(raw).digest();
}
export function publicKey(key: KeyObject) {
  return Buffer.from(createPublicKey(key).export({format:"jwk"}).x!, "base64url");
}
type NodeScope = { environment: string; instance_id: string };
function recoveryRecord(node: NodeScope, wallet: string, creationTask: string) {
  return ["recovery-key", node.environment, node.instance_id, wallet, creationTask].join("/");
}
const generations = new WeakMap<KeyObject, Record<string,string>>();
export function credentialVersion(key: KeyObject, env: string, instance: string) {
  return generations.get(key)?.[env + "/" + instance] ?? "1";
}
export class Vault {
  readonly db: DatabaseSync;
  readonly key: Buffer;
  readonly identity: KeyObject;

  constructor(pass: Buffer, initialize: boolean, path = join(ownerDirectory("data"), "owner.sqlite")) {
    const st = lstatSync(path,{throwIfNoEntry:false});
    if (!st && !initialize) throw Error("OWNER_INIT_REQUIRED");
    if (st) {
      if (!st.isFile() || st.uid !== process.getuid?.() || st.mode & 0o077) throw Error("UNSAFE_OWNER_FILE");
    }
    this.db = new DatabaseSync(path);
    try {
      this.db.exec("PRAGMA busy_timeout=10000; PRAGMA synchronous=FULL; BEGIN IMMEDIATE");
      this.db.exec("CREATE TABLE IF NOT EXISTS vault (name TEXT PRIMARY KEY, value BLOB NOT NULL)");
      const row = this.db.prepare("SELECT value FROM vault WHERE name='salt-v1'").get();
      if (!row && (!initialize || this.db.prepare("SELECT 1 FROM vault LIMIT 1").get())) throw Error("OWNER_STORE_INVALID");
      const salt = row ? Buffer.from(row.value as Uint8Array) : randomBytes(16);
      if (salt.length !== 16) throw Error("OWNER_STORE_INVALID");
      this.key = scryptSync(pass,salt,32,{N:131072,r:8,p:1,maxmem:256*1024*1024});
      if (!row) {
        this.db.prepare("INSERT INTO vault VALUES ('salt-v1',?)").run(salt);
        const der = generateKeyPairSync("ed25519").privateKey.export({format:"der",type:"pkcs8"});
        try { this.setBytes("identity",der); } finally { der.fill(0); }
      }
      const der = this.bytes("identity");
      if (!der) throw Error("OWNER_STORE_INVALID");
      try { this.identity = createPrivateKey({key:der,format:"der",type:"pkcs8"}); } finally { der.fill(0); }
      generations.set(this.identity, this.get<Record<string,string>>("owner-generations") ?? {});
      this.db.exec("COMMIT");
    } catch (error) { this.db.close(); throw error; }
  }
  private bytes(name: string) {
    const row = this.db.prepare("SELECT value FROM vault WHERE name=?").get(name);
    if (!row) return undefined;
    const data = Buffer.from(row.value as Uint8Array);
    const cipher = createDecipheriv("aes-256-gcm",this.key,data.subarray(0,12));
    cipher.setAAD(Buffer.from("wallet-owner/v1/"+name));
    cipher.setAuthTag(data.subarray(12,28));
    return Buffer.concat([cipher.update(data.subarray(28)),cipher.final()]);
  }
  private setBytes(name: string, data: Buffer) {
    const iv = randomBytes(12);
    const cipher = createCipheriv("aes-256-gcm",this.key,iv);
    cipher.setAAD(Buffer.from("wallet-owner/v1/"+name));
    const encrypted = Buffer.concat([cipher.update(data),cipher.final()]);
    const saved=this.db.prepare("INSERT OR REPLACE INTO vault(name,value) SELECT ?,? WHERE ?='handover/stopped' OR NOT EXISTS(SELECT 1 FROM vault WHERE name='handover/stopped')").run(name,Buffer.concat([iv,cipher.getAuthTag(),encrypted]),name);
    if(!saved.changes)throw Error("OLD_OWNER_STOPPED");
  }
  saveRecoveryKey(node: NodeScope, wallet: string, creationTask: string, key: Buffer) {
    if (key.length !== 32) throw Error("RECOVERY_KEY_MUST_BE_RAW32");
    this.setBytes(recoveryRecord(node, wallet, creationTask), key);
  }
  // Older tasks may only have an externally held key. Never generate one on read.
  readRecoveryKey(node: NodeScope, wallet: string, creationTask: string) {
    return this.bytes(recoveryRecord(node, wallet, creationTask));
  }
  get<T>(name: string): T | undefined {
    const bytes = this.bytes(name);
    if (bytes) try { return JSON.parse(bytes.toString()); } finally { bytes.fill(0); }
  }
  set(name: string, data: unknown) {
    const bytes = Buffer.from(JSON.stringify(data));
    try { this.setBytes(name,bytes); } finally { bytes.fill(0); }
  }
  migrationRows(): [string, Buffer][] {
    return this.db.prepare("SELECT name FROM vault ORDER BY name").all()
      .map(row => String(row.name)).filter(name => name !== "salt-v1" && !name.startsWith("recovery-key/") && !name.startsWith("handover/"))
      .map(name => [name,this.bytes(name)!]);
  }
  importRows(rows: [string, Buffer][]) {
    for (const [name,value] of rows) {
      if(name === "salt-v1" || name.startsWith("recovery-key/") || name.startsWith("handover/")) throw Error("INVALID_MIGRATION");
      this.setBytes(name,value);
    }
  }
  assertCurrentSigner() {
    if(this.get("handover/stopped"))throw Error("OLD_OWNER_STOPPED");
    const current=this.get<string>("active-owner-key-id");
    if(current && current!==keyId(publicKey(this.identity)).toString("hex"))throw Error("OWNER_SIGNER_CHANGED");
  }
  namesUnder(prefix:string) {
    return this.db.prepare("SELECT name FROM vault WHERE substr(name,1,?)=? ORDER BY name").all(prefix.length,prefix).map(row=>String(row.name));
  }
  registeredAliases() {
    return this.db.prepare("SELECT name FROM vault WHERE name LIKE 'registration/%' ORDER BY name").all()
      .map(row => String(row.name).slice("registration/".length));
  }
  installIdentity(key: KeyObject, versions: Record<string,string>) {
    const der = key.export({format:"der",type:"pkcs8"});
    try { this.setBytes("identity",der); this.set("owner-generations",versions); this.set("active-owner-key-id",keyId(publicKey(key)).toString("hex")); }
    finally { der.fill(0); }
  }
  remove(name: string) { this.db.prepare("DELETE FROM vault WHERE name=?").run(name); }
  transaction<T>(work: () => T): T {
    this.db.exec("BEGIN IMMEDIATE");
    try { const result = work(); this.db.exec("COMMIT"); return result; }
    catch (error) { this.db.exec("ROLLBACK"); throw error; }
  }
  close() { this.key.fill(0); this.db.close(); }
}
