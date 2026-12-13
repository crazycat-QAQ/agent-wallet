import assert from "node:assert/strict";
import { chmod, mkdir, mkdtemp, readFile, rm, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { createEnvelope } from "../dist/identity/envelope.js";
import { addProfile, inspectProfile, namedProfile, profiles } from "../dist/state/profiles.js";

async function fixture(t) {
  const dir = await mkdtemp(join(tmpdir(), "cli profiles "));
  const previous = process.env.XDG_DATA_HOME;
  process.env.XDG_DATA_HOME = dir;
  t.after(async () => {
    if (previous === undefined) delete process.env.XDG_DATA_HOME;
    else process.env.XDG_DATA_HOME = previous;
    await rm(dir, { recursive: true, force: true });
  });
  return dir;
}

test("name the existing identity and reference a second data home without copying either key", async t => {
  const dir = await fixture(t);
  const hd = join(dir, "local hd", "data");
  const identities = [];
  for (const home of [dir, hd]) {
    const path = join(home, "agent-wallet");
    await mkdir(path, { recursive: true, mode: 0o700 });
    const envelope = createEnvelope(Buffer.from("fixture passphrase"));
    identities.push(envelope);
    await writeFile(join(path, "identity.json"), envelope.serialized, { mode: 0o600 });
  }
  assert.deepEqual(await profiles(), []);
  assert.equal((await addProfile("personal")).key_id, identities[0].identity.key_id);
  const business = await addProfile("business", hd);
  assert.equal(business.key_id, identities[1].identity.key_id);
  assert.deepEqual(await addProfile("business", hd), business);
  const registry = join(dir, "agent-wallet", "profiles.json");
  assert.equal((await stat(registry)).mode & 0o777, 0o600);
  assert.doesNotMatch(await readFile(registry, "utf8"), /ciphertext|passphrase|private_key/);
  const list = await profiles();
  assert.deepEqual(list.map(p => p.name), ["personal", "business"]);
  const selected = namedProfile(list, "business");
  assert.deepEqual(await inspectProfile(selected), business);
  await assert.rejects(addProfile("personal", hd), /PROFILE_CONFLICT/);
  await assert.rejects(addProfile("other", hd), /PROFILE_CONFLICT/);
  const imported = join(hd, "agent-wallet", "identity.json");
  assert.equal(await readFile(imported, "utf8"), identities[1].serialized);
  await writeFile(imported, identities[0].serialized);
  await assert.rejects(inspectProfile(selected), /PROFILE_IDENTITY_CHANGED/);
  await rm(imported);
  await assert.rejects(inspectProfile(selected), /IDENTITY_NOT_FOUND/);
});

test("new profiles use distinct homes and bad registrations cannot replace the registry", async t => {
  const dir = await fixture(t);
  const registry = join(dir, "agent-wallet", "profiles.json");
  await assert.rejects(addProfile("../bad"), /PROFILE_NAME/);
  await assert.rejects(addProfile("other", "relative"), /PROFILE_PATH/);
  await assert.rejects(addProfile("other", dir), /PROFILE_PRIMARY_REQUIRED/);
  assert.equal((await addProfile("primary")).data_home, dir);
  const cfg = join(dir, "second config");
  const second = await addProfile("second", undefined, cfg);
  assert.equal(second.data_home, join(dir, "agent-wallet", "profiles", "second"));
  assert.equal(second.config_home, cfg);
  await writeFile(registry + ".pending", "", { mode: 0o600 });
  await assert.rejects(addProfile("third"), /PROFILE_BUSY/);
  assert.equal((await profiles()).length, 2);
  await chmod(registry, 0o644);
  await assert.rejects(profiles(), /UNSAFE_FILE/);
  await chmod(registry, 0o600);
  await writeFile(registry, '{"version":1,"profiles":[]}');
  await assert.rejects(profiles(), /PROFILE_INVALID/);
});
