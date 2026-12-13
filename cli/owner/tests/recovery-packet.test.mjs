import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { readPacket } from "../dist/wallets/recovery-catalog.js";

test("validate raw backup bytes and the stored envelope against the ciphertext digest", (t) => {
  const dir = mkdtempSync(join(tmpdir(), "owner-recovery-packet-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const file = join(dir, "copy");
  const ciphertext = Buffer.from([0x7b, 0xff, 0x00, 0x9b]);
  const digest = createHash("sha256").update(ciphertext).digest("hex");
  writeFileSync(file, ciphertext);
  assert.deepEqual(readPacket(file, digest), ciphertext);
  writeFileSync(file, JSON.stringify({ Version: 1, Ciphertext: ciphertext.toString("base64") }));
  assert.deepEqual(readPacket(file, digest), ciphertext);
  assert.throws(() => readPacket(file, "0".repeat(64)), /BACKUP_FILE_MISMATCH/);
  writeFileSync(file, '{"Version":');
  assert.throws(() => readPacket(file, digest), /INVALID_BACKUP_FILE/);
});
