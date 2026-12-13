// Run only with the disposable deployment created by owner_keygen.py.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync, realpathSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
const dist = new URL(".", pathToFileURL(realpathSync(process.env.WALLET_OWNER)));
const { Vault } = await import(new URL("state/vault.js", dist));
const { readNode } = await import(new URL("nodes/registry.js", dist));
const { post } = await import(new URL("nodes/transport.js", dist));
const { verifyRecord, decodeMap } = await import(new URL("wallets/receipts.js", dist));
const password = readFileSync(Number(process.argv[3]));
const v = new Vault(password, false);
password.fill(0);
function checkRecoveryKeys(taskId, imported = false) {
  const task = v.get("task/" + taskId);
  const deliveries = decodeMap(Buffer.from(task.body, "base64")).get(11);
  const refs = task.aliases.map((alias, i) => {
    const { pin } = readNode(v, alias);
    const key = v.readRecoveryKey(pin, task.wallet, task.id);
    assert.ok(key && key.length === 32);
    try {
      const ref = createHash("sha256").update("agent-wallet/mpc-recovery-id/v1\0").update(key).digest("hex");
      assert.equal(ref, deliveries[i][3]);
      if (imported) {
        const path = join(process.env.XDG_DATA_HOME, "..", task.id + "-" + ["a","b"][i] + ".raw");
        const supplied = readFileSync(path);
        try { assert.ok(key.equals(supplied)); } finally { supplied.fill(0); }
      }
      return ref;
    } finally { key.fill(0); }
  });
  assert.notEqual(refs[0], refs[1]);
}
try {
  const a = readNode(v, "A"),
    b = readNode(v, "B"),
    task = v.get("task/CREATE1");
  const send = (target, box) =>
    post(target, "/v1/admin/tasks:submit", { body: task.body, proof: task.proof, sealed_input: box });
  if (process.argv[2] === "delivery") {
    checkRecoveryKeys("CREATE1");
    await assert.rejects(send({ ...b, ca: a.ca }, task.boxes[1]), (err) =>
      ["DEPTH_ZERO_SELF_SIGNED_CERT", "UNABLE_TO_VERIFY_LEAF_SIGNATURE"].includes(err.code),
    );
    await assert.rejects(send(b, task.boxes[0]), /NODE_REJECTED/);
    const wrong = Buffer.from(task.boxes[1], "base64");
    wrong[wrong.length - 1] ^= 1;
    await assert.rejects(send(b, wrong.toString("base64")), /NODE_REJECTED/);
    assert.ok(v.get("pending-password/CREATE1/A"));
    assert.equal(v.get("pending-password/CREATE1/B"), undefined);
  } else if (process.argv[2] === "imported-keys") {
    checkRecoveryKeys("CREATE2", true);
  } else if (process.argv[2] === "all-keys") {
    checkRecoveryKeys("CREATE1");
    checkRecoveryKeys("KEYGEN3");
    for (const node of [a,b]) {
      assert.equal(v.readRecoveryKey(node.pin, "W3", "BIND3"), undefined);
      assert.equal(v.readRecoveryKey(node.pin, "W2", "CREATE2"), undefined);
    }
  } else {
    checkRecoveryKeys("CREATE1");
    const evidence = v.get("commit/CREATE1/A").receipt;
    const check = (raw, pin) =>
      verifyRecord(raw, pin, b.pin, task, "task.receipt", task.id, Buffer.from(task.digest, "hex"));
    check(evidence, a.pin);
    assert.throws(() => check(evidence, { ...a.pin, device_public_key: b.pin.device_public_key }));
    const wire = JSON.parse(Buffer.from(evidence, "base64"));
    const proof = Buffer.from(wire.proof, "base64");
    proof[proof.length - 1] ^= 1;
    wire.proof = proof.toString("base64");
    assert.throws(() => check(Buffer.from(JSON.stringify(wire)).toString("base64"), a.pin));
  }
} finally {
  v.close();
}
