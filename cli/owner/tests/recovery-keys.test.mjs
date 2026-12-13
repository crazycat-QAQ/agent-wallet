import test from "node:test";
import assert from "node:assert/strict";
import {randomBytes} from "node:crypto";
import {mkdtempSync, readFileSync, rmSync, statSync, writeFileSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {Vault} from "../dist/state/vault.js";
import {recoveryKeys} from "../dist/state/recovery-keys.js";
import {readNewArchivePassphrase} from "../dist/identity/passphrase.js";

test("interactive export retries a reused Owner passphrase and a mismatched confirmation", async t => {
  const owner = randomBytes(24), accepted = randomBytes(24);
  const entries = [Buffer.from(owner), randomBytes(24), randomBytes(24), Buffer.from(accepted), Buffer.from(accepted)];
  const prompts = [], errors = [];
  t.mock.method(process.stderr, "write", message => { errors.push(message); return true; });
  const result = await readNewArchivePassphrase(owner, undefined, async (fd, prompt) => {
    assert.equal(fd, undefined);
    prompts.push(prompt);
    return entries[prompts.length-1];
  });
  assert.match(prompts[0],/must differ from your Owner passphrase/);
  assert.deepEqual(prompts,[prompts[0],prompts[0],prompts[2],prompts[0],prompts[2]]);
  assert.match(errors[0],/Choose a different archive passphrase/);
  assert.match(errors[1],/do not match/);
  assert.deepEqual(result,accepted);
  result.fill(0);
  for (const value of entries) assert.deepEqual(value,Buffer.alloc(24));
});

test("archive FD input never retries and cancelling confirmation clears the first entry", async () => {
  const owner = randomBytes(24), first = randomBytes(24);
  let reads = 0;
  await assert.rejects(readNewArchivePassphrase(owner, 4, async fd => {
    assert.equal(++reads,1);
    assert.equal(fd,4);
    return Buffer.from(owner);
  }), /SEPARATE_ARCHIVE_PASSPHRASE_REQUIRED/);
  let cancelled = false;
  await assert.rejects(readNewArchivePassphrase(owner, undefined, async () => {
    if (cancelled) throw Error("UNLOCK_REQUIRED");
    cancelled = true;
    return first;
  }), /UNLOCK_REQUIRED/);
  assert.deepEqual(first, Buffer.alloc(24));
});

test("offline key archive is owner-bound, additive, authenticated and independent of handover", t => {
  const umask = process.umask(0o077);
  t.after(() => process.umask(umask));
  const dir = mkdtempSync(join(tmpdir(), "recovery-keys-"));
  const pass = randomBytes(32), offline = randomBytes(32), archive = join(dir, "keys.bin");
  const source = new Vault(pass,true,join(dir,"source.sqlite"));
  const target = new Vault(pass,true,join(dir,"other.sqlite"));
  t.after(() => { source.close(); target.close(); rmSync(dir,{force:true,recursive:true}); });
  const A = {environment:"sepolia",instance_id:"A"}, B = {...A,instance_id:"B"};
  const a = randomBytes(32), b = randomBytes(32), hd = randomBytes(32);
  const run = (v,action,key=offline) => recoveryKeys(v,action,archive,key);
  assert.throws(() => run(source,"export"),/NO_RECOVERY_KEYS/);
  source.saveRecoveryKey(A,"W1","CREATE1",a);
  source.saveRecoveryKey(B,"W1","CREATE1",b);
  source.saveRecoveryKey(A,"hd","HD-P1",hd);
  const out = run(source,"export");
  assert.equal(out.count,3);
  assert.equal(statSync(archive).mode & 0o777,0o600);
  assert.equal(source.get("handover/stopped"),undefined);
  const bytes = readFileSync(archive);
  for (const secret of [a,b,hd,Buffer.from("CREATE1")]) assert(!bytes.includes(secret));
  assert.throws(() => run(source,"export"),/RECOVERY_ARCHIVE_EXISTS/);
  assert.throws(() => run(target,"import"),/RECOVERY_ARCHIVE_OWNER_MISMATCH/);
  assert.throws(() => run(source,"check",randomBytes(32)),/INVALID_RECOVERY_ARCHIVE/);
  // Simulate a migrated Owner database. Handover excludes recovery-key rows.
  const migrated = join(dir,"migrated.sqlite"), before = new Vault(pass,true,migrated);
  before.importRows(source.migrationRows());
  before.close();
  const v = new Vault(pass,false,migrated);
  try {
    assert.equal(run(v,"check").missing_locally,3);
    assert.equal(v.readRecoveryKey(A,"W1","CREATE1"),undefined);
    v.saveRecoveryKey(B,"W1","CREATE1",a);
    assert.throws(() => run(v,"import"),/RECOVERY_KEY_CONFLICT/);
    assert.equal(v.readRecoveryKey(A,"W1","CREATE1"),undefined);
    assert.deepEqual(v.readRecoveryKey(B,"W1","CREATE1"),a);
    v.remove("recovery-key/sepolia/B/W1/CREATE1");
    assert.equal(run(v,"import").imported,3);
    assert.equal(run(v,"import").imported,0);
    assert.deepEqual(v.readRecoveryKey(A,"W1","CREATE1"),a);
    assert.deepEqual(v.readRecoveryKey(B,"W1","CREATE1"),b);
    assert.deepEqual(v.readRecoveryKey(A,"hd","HD-P1"),hd);
    v.saveRecoveryKey(A,"W2","CREATE2",randomBytes(32));
    assert.equal(run(v,"check").not_in_archive,1);
    bytes[bytes.length-1] ^= 1;
    writeFileSync(archive,bytes);
    assert.throws(() => run(v,"import"),/INVALID_RECOVERY_ARCHIVE/);
  } finally {v.close();}
});
