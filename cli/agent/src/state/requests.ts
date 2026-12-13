import { randomUUID } from "node:crypto";
import { constants, promises as fs } from "node:fs";
import { join } from "node:path";
import type { DatabaseSync, SQLOutputValue } from "node:sqlite";
import { appDirectory, privateDirectory } from "./files.js";
import { decode, encode, schema, token, uint, requireWire, type AgentScope, type Replay } from "../protocol/wire.js";

export type RequestScope = AgentScope & { keyId: string };
export type Packet = { path: string; method: "POST" | "GET"; body: Buffer; proof: Buffer };
type RecordRow = Record<string,SQLOutputValue>;
function unpack(row: RecordRow) {
  return { path: String(row.path), method: String(row.method) as Packet["method"],
    body: Buffer.from(row.body as Uint8Array), proof: Buffer.from((row.renewed_proof ?? row.proof) as Uint8Array),
    request: String(row.operation), receipt: row.receipt === null ? undefined : Buffer.from(row.receipt as Uint8Array) };
}

export class RequestJournal {
  private constructor(private db: DatabaseSync) {}
  static async open() {
    const { DatabaseSync } = await import("node:sqlite");
    const dir = appDirectory("data");
    await privateDirectory(dir, true);
    const path = join(dir, "requests.sqlite");
    const file = await fs.open(path, constants.O_NOFOLLOW | constants.O_RDWR | constants.O_CREAT | constants.O_NONBLOCK, 0o600);
    try {
      const st = await file.stat();
      if (!st.isFile() || st.uid !== process.getuid?.() || st.mode & 0o077 || st.nlink !== 1) throw Error("UNSAFE_FILE");
    } finally { await file.close(); }
    const db = new DatabaseSync(path);
    try {
      db.exec(`PRAGMA busy_timeout=10000; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON;
        CREATE TABLE IF NOT EXISTS business(
          session TEXT PRIMARY KEY, environment TEXT NOT NULL, instance TEXT NOT NULL, wallet TEXT NOT NULL,
          business_key TEXT NOT NULL, agent TEXT NOT NULL, key_id TEXT NOT NULL, credential TEXT NOT NULL,
          intent BLOB NOT NULL, UNIQUE(environment,instance,wallet,business_key));
        CREATE TABLE IF NOT EXISTS stages(
          session TEXT NOT NULL REFERENCES business(session), stage TEXT NOT NULL, sequence INTEGER NOT NULL,
          operation TEXT UNIQUE NOT NULL, method TEXT NOT NULL, path TEXT NOT NULL, body BLOB NOT NULL, proof BLOB NOT NULL,
          receipt BLOB, PRIMARY KEY(session,stage), UNIQUE(session,sequence));
        CREATE UNIQUE INDEX IF NOT EXISTS one_pending ON stages(session) WHERE receipt IS NULL;
        CREATE TABLE IF NOT EXISTS binding_proofs(
          environment TEXT NOT NULL, instance TEXT NOT NULL, application TEXT NOT NULL, key_id TEXT NOT NULL,
          digest TEXT NOT NULL, proof BLOB NOT NULL, expires INTEGER NOT NULL,
          PRIMARY KEY(environment,instance,application,key_id));
        CREATE TABLE IF NOT EXISTS broadcasts(txhash TEXT, label TEXT, report TEXT UNIQUE NOT NULL, outcome TEXT, PRIMARY KEY(txhash,label));
        CREATE TABLE IF NOT EXISTS contract_abis(chain TEXT, address TEXT, contents TEXT NOT NULL, digest TEXT NOT NULL, PRIMARY KEY(chain,address));
        CREATE TABLE IF NOT EXISTS derive_renewals(
          operation TEXT PRIMARY KEY REFERENCES stages(operation), proof BLOB NOT NULL);`);
      return new RequestJournal(db);
    } catch (err) { db.close(); throw err; }
  }
  close() { this.db.close(); }
  payment(scope: RequestScope, business?: string, job?: string) {
    // Match the complete business index when possible. Older receipts are JSON
    // stored as BLOBs. Cast explicitly and ignore malformed unrelated rows.
    const selector = business !== undefined ? "business_key=?" :
      "CASE WHEN json_valid(CAST(receipt AS TEXT)) THEN json_extract(CAST(receipt AS TEXT),'$.request_id') END=?";
    const row = this.db.prepare(`SELECT business_key,intent,receipt,
      EXISTS (SELECT 1 FROM stages c WHERE c.session=business.session AND c.stage='confirm') AS confirm_started
      FROM business JOIN stages USING(session) WHERE environment=? AND instance=? AND wallet=? AND agent=?
      AND credential=? AND key_id=? AND stage='prepare' AND ${selector}`)
      .get(scope.environment,scope.instance,scope.wallet,scope.agent,String(scope.credential),scope.keyId,business ?? job ?? null);
    if (!row) throw Error("REQUEST_EVIDENCE_MISSING");
    const receipt = row.receipt ? JSON.parse(Buffer.from(row.receipt as Uint8Array).toString()) : undefined;
    if (job !== undefined && receipt?.request_id !== job) throw Error("REQUEST_EVIDENCE_MISSING");
    return {receipt, confirmStarted:row.confirm_started === 1, business:String(row.business_key),
      intent:schema(decode(Buffer.from(row.intent as Uint8Array),100*1024),4)};
  }
  activeBroadcast(hash: string,label: string) {
    const row = this.db.prepare("SELECT report,outcome FROM broadcasts WHERE txhash=? AND label=?").get(hash,label);
    return row && {id:String(row.report),outcome:row.outcome === null ? undefined : String(row.outcome)};
  }
  beginBroadcast(hash: string,label: string) {
    token(label);
    const inserted = this.db.prepare("INSERT INTO broadcasts VALUES(?,?,?,NULL) ON CONFLICT(txhash,label) DO NOTHING")
      .run(hash,label,randomUUID());
    const row = this.db.prepare("SELECT report,outcome FROM broadcasts WHERE txhash=? AND label=?").get(hash,label)!;
    return {first:!!inserted.changes,id:String(row.report),outcome:row.outcome && String(row.outcome)};
  }
  finishBroadcast(id: string,outcome: string) {
    this.db.prepare("UPDATE broadcasts SET outcome=? WHERE report=? AND outcome IS NULL").run(outcome,id);
    return String(this.db.prepare("SELECT outcome FROM broadcasts WHERE report=?").get(id)!.outcome);
  }
  storeABI(chain: string,address: string,contents: string,digest: string,replace: boolean) {
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const old = this.loadABI(chain,address);
      if (old && old.digest !== digest && !replace) throw Error("IDEMPOTENCY_CONFLICT");
      this.db.prepare("INSERT OR REPLACE INTO contract_abis VALUES(?,?,?,?)").run(chain,address,contents,digest);
      this.db.exec("COMMIT");
    } catch(e) { this.db.exec("ROLLBACK"); throw e; }
  }
  loadABI(chain: string,address: string) {
    return this.db.prepare("SELECT contents,digest FROM contract_abis WHERE chain=? AND address=?").get(chain,address);
  }

  derivedAddress(scope: AgentScope, chain: string, id: string) {
    const rows = this.db.prepare("SELECT receipt FROM stages JOIN business USING(session) WHERE environment=? AND instance=? AND wallet=? AND intent=? AND stage='address.derive' AND receipt IS NOT NULL").iterate(scope.environment,scope.instance,scope.wallet,encode(["address.derive",chain]));
    for (const row of rows) {
      const receipt = schema(decode(Buffer.from(row.receipt as Uint8Array),4096),3);
      if (receipt.get(2) === id) return String(receipt.get(3));
    }
    throw Error("ADDRESS_MISMATCH");
  }

  bindingProof(environment: string, instance: string, application: string, key: string, digest: string,
    now: number, expires: number, build: () => Buffer): Buffer {
    const scope = [environment, instance, application, key];
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const old = this.db.prepare("SELECT * FROM binding_proofs WHERE environment=? AND instance=? AND application=? AND key_id=?").get(...scope);
      if (old && old.digest !== digest) throw Error("IDEMPOTENCY_CONFLICT");
      const reuse = old && Number(old.expires) > now;
      const proof = reuse ? Buffer.from(old.proof as Uint8Array) : build();
      if (!reuse) this.db.prepare("INSERT INTO binding_proofs VALUES(?,?,?,?,?,?,?) ON CONFLICT(environment,instance,application,key_id) DO UPDATE SET proof=excluded.proof, expires=excluded.expires")
        .run(...scope, digest, proof, expires);
      this.db.exec("COMMIT");
      return proof;
    } catch (error) {
      this.db.exec("ROLLBACK");
      throw error;
    }
  }

  // A new business allocates a private replay session. A resume must find its original evidence.
  stage(scope: RequestScope, business: string, intent: Buffer, stage: string, mode: "start" | "resume",
    build: (replay: Replay) => Packet) {
    token(scope.environment,64); token(scope.instance); token(scope.wallet); token(scope.agent);
    uint(scope.credential); token(business,256); token(stage);
    requireWire(/^[a-f0-9]{64}$/.test(scope.keyId) && intent.length > 0);
    const target = [scope.environment,scope.instance,scope.wallet,business];
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const prior = this.db.prepare("SELECT * FROM business WHERE environment=? AND instance=? AND wallet=? AND business_key=?").get(...target);
      if (prior && (prior.key_id !== scope.keyId || prior.agent !== scope.agent || prior.credential !== String(scope.credential)))
        throw Error("REQUEST_IDENTITY_CHANGED");
      if (prior && !Buffer.from(prior.intent as Uint8Array).equals(intent)) throw Error("IDEMPOTENCY_CONFLICT");
      if (!prior && mode === "resume") throw Error("REQUEST_EVIDENCE_MISSING");
      const session = prior ? String(prior.session) : randomUUID();
      if (!prior) this.db.prepare("INSERT INTO business VALUES(?,?,?,?,?,?,?,?,?)")
        .run(session,...target,scope.agent,scope.keyId,String(scope.credential),intent);
      const find = this.db.prepare(`SELECT stages.*, derive_renewals.proof AS renewed_proof
        FROM stages LEFT JOIN derive_renewals USING(operation) WHERE session=? AND stage=?`);
      let row = find.get(session,stage);
      if (!row) {
        if (mode === "resume") throw Error("REQUEST_EVIDENCE_MISSING");
        const last = this.db.prepare("SELECT sequence,receipt FROM stages WHERE session=? ORDER BY sequence DESC LIMIT 1");
        last.setReadBigInts(true);
        const head = last.get(session);
        if (head && head.receipt === null) throw Error("REQUEST_PENDING");
        const sequence = head ? BigInt(head.sequence as bigint) + 1n : 1n;
        const issued = Date.now();
        const replay = {message:randomUUID(), session, sequence, issued, expires:issued + 60_000, request:randomUUID(), idempotency:randomUUID()};
        const packet = build(replay);
        this.db.prepare("INSERT INTO stages VALUES(?,?,?,?,?,?,?,?,NULL)").run(session,stage,sequence,replay.request,
          packet.method,packet.path,packet.body,packet.proof);
        row = find.get(session,stage)!;
      }
      const packet = unpack(row);
      this.db.exec("COMMIT");
      return packet;
    } catch (error) { this.db.exec("ROLLBACK"); throw error; }
  }
  // Keep the first signed packet. If another process renewed it first, use its persisted proof.
  renewDerivation(operation: string, expired: Buffer, sign: () => Buffer): Buffer {
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const row = this.db.prepare(`SELECT COALESCE(r.proof,s.proof) AS proof FROM stages s
        LEFT JOIN derive_renewals r USING(operation) WHERE s.operation=? AND s.stage='address.derive'`).get(operation);
      if (!row) throw Error("REQUEST_EVIDENCE_MISSING");
      let proof = Buffer.from(row.proof as Uint8Array);
      if (proof.equals(expired)) {
        const renewed = sign();
        this.db.prepare(`INSERT INTO derive_renewals(operation,proof) VALUES(?,?)
          ON CONFLICT(operation) DO UPDATE SET proof=excluded.proof`).run(operation,renewed);
        proof = Buffer.from(renewed);
      }
      this.db.exec("COMMIT");
      return proof;
    } catch (error) { this.db.exec("ROLLBACK"); throw error; }
  }

  acknowledge(operation: string, receipt: Buffer) {
    requireWire(receipt.length > 0 && receipt.length <= 512*1024);
    const updated = this.db.prepare("UPDATE stages SET receipt=? WHERE operation=? AND receipt IS NULL").run(receipt,operation);
    if (!updated.changes) {
      const prior = this.db.prepare("SELECT receipt FROM stages WHERE operation=?").get(operation);
      if (!prior || !Buffer.from(prior.receipt as Uint8Array).equals(receipt)) throw Error("REQUEST_RECEIPT_CONFLICT");
    }
  }
}
