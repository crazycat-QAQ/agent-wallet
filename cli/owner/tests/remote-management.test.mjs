import assert from "node:assert/strict";
import { createPrivateKey } from "node:crypto";
import { readFileSync } from "node:fs";
import test from "node:test";
import { CipherSuite, DhkemX25519HkdfSha256, HkdfSha256 } from "@hpke/core";
import { Chacha20Poly1305 } from "@hpke/chacha20poly1305";
import { hash, signCommand } from "../dist/protocol/wire.js";
import {
  managementBytes,
  inputInfo,
  managementRequest,
  operationLookup,
  operationReceipt,
} from "../dist/protocol/remote-management.js";

const fixture = JSON.parse(
  readFileSync(
    new URL("../../../protocol/testdata/owner-remote-management-v1/vectors.json", import.meta.url),
  ),
);
const owner = createPrivateKey({
  format: "der",
  type: "pkcs8",
  key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), Buffer.alloc(32, 7)]),
});
const chain = {
  credential: 2,
  sequence: 3,
  previous: Buffer.alloc(32, 5),
  issued: 1800000000000,
  expires: 1800000300000,
};
const password = Buffer.from("public-test-wallet-password"),
  recovery = Buffer.alloc(32, 9);
const encryptedPackage = Buffer.from("public-encrypted-package-fixture"),
  packageHash = hash("", encryptedPackage);
const forAction = (q) =>
  q.action.endsWith("backup-health") ? { ...chain, sequence: 1, previous: Buffer.alloc(32) } : chain;
const from64 = (data) => Buffer.from(data, "base64");

function example(s) {
  const q = { action: s.action, operation: s.operation };
  if (s.action === "wallet.change-protector") return { ...q, wallet: "W1", expectedWrapperVersion: 3 };
  if (s.action === "wallet.create") return { ...q, creation: "creation-1" };
  Object.assign(q, { wallet: "W1", version: 3 });
  switch (s.action) {
    case "wallet.unlock":
      return { ...q, seconds: 120 };
    case "wallet.backup":
      return { ...q, destination: "local" };
    case "wallet.verify-backup":
      return { ...q, packageHash, creation: "creation-1", verification: "verify-1" };
    case "wallet.verify-stored":
    case "wallet.backup-health":
      return { ...q, packageHash };
    default:
      return { ...q, packageHash, config: Buffer.alloc(32, 1) };
  }
}

test("Owner reproduces the public Go-checked bodies, Owner signatures and independent lookups", () => {
  for (const s of fixture.samples) {
    const pin = fixture.pins[s.node],
      q = example(s);
    const inputId = s.sealed_input ? hash("", from64(s.sealed_input)).toString("hex") : "";
    const body = managementBytes(pin, q, inputId);
    assert.equal(body.toString("base64"), s.body);
    const digest = hash("agent-wallet/local-management-body/v1\0", body);
    assert.equal(digest.toString("hex"), s.body_hash);
    assert.equal(
      signCommand(owner, {
        ...forAction(q),
        env: "test",
        instance: s.node,
        wallet: q.wallet,
        operation: q.operation,
        type: q.action + (s.sealed_input ? ".sealed.v1" : ".v1"),
        digest,
      }).proof,
      s.proof,
    );
    if (s.lookup) {
      const query = "find-" + q.operation;
      assert.deepEqual(operationLookup(owner, pin, q, body, query, chain), s.lookup);
      for (const receipt of s.receipts) {
        assert.deepEqual(operationReceipt(receipt, pin, q, body, query), receipt);
        assert.throws(() =>
          operationReceipt({ ...receipt, body_hash: "00".repeat(32) }, pin, q, body, query),
        );
        assert.throws(() => operationReceipt({ ...receipt, query_id: "other" }, pin, q, body, query));
      }
      assert.throws(() =>
        operationLookup(owner, fixture.pins[s.node === "A" ? "B" : "A"], q, body, query, chain),
      );
    }
  }
});

test("fresh packets bind the complete box, original scope and only the required secret slots", async () => {
  const suite = new CipherSuite({
    kem: new DhkemX25519HkdfSha256(),
    kdf: new HkdfSha256(),
    aead: new Chacha20Poly1305(),
  });
  for (const s of fixture.samples) {
    const q = example(s),
      pin = fixture.pins[s.node];
    const needsPassword = [
      "wallet.change-protector",
      "wallet.create",
      "wallet.backup",
      "wallet.verify-backup",
      "wallet.unlock",
    ].includes(q.action);
    const needsRecovery = [
      "wallet.backup",
      "wallet.verify-backup",
      "wallet.verify-stored",
      "mpc.verify-stored",
    ].includes(q.action);
    const input = {
      ...(q.action === "wallet.change-protector" && { newPassword: Buffer.from("public-new-password") }),
      ...(needsPassword && { password }),
      ...(needsRecovery && { recovery }),
      ...(q.action === "wallet.verify-backup" && { encryptedPackage }),
    };
    const fresh = await managementRequest(owner, pin, q, input, forAction(q));
    if (!s.sealed_input) {
      assert.deepEqual(fresh, { body: s.body, proof: s.proof });
      continue;
    }
    assert.equal(
      fresh.proof,
      signCommand(owner, {
        ...chain,
        env: pin.environment,
        instance: s.node,
        wallet: q.wallet,
        operation: q.operation,
        type: q.action + ".sealed.v1",
        digest: hash("agent-wallet/local-management-body/v1\0", from64(fresh.body)),
      }).proof,
    );
    const box = from64(fresh.sealed_input);
    assert.notEqual(fresh.sealed_input, s.sealed_input);
    assert.equal(managementBytes(pin, q, hash("", box).toString("hex")).toString("base64"), fresh.body);
    assert.equal(box.readUInt32BE(0), pin.recipient_version);
    assert.equal(box.subarray(4, 36).toString("hex"), pin.recipient_id);
    const info = inputInfo(pin, managementBytes(pin, q, "0".repeat(64)));
    const sk = await suite.kem.deserializePrivateKey(Buffer.alloc(32, s.node === "A" ? 31 : 32));
    const open = (context, key) =>
      suite.open({ recipientKey: key, info: context, enc: box.subarray(36, 68) }, box.subarray(68));
    const plain = Buffer.from(await open(info, sk));
    const plen = plain.readUInt16BE(0);
    assert.deepEqual(plain.subarray(2, 2 + plen), input.password ?? Buffer.alloc(0));
    assert.equal(plain.readUInt16BE(2 + plen), (input.newPassword ?? input.recovery)?.length ?? 0);
    assert.deepEqual(plain.subarray(4 + plen), input.newPassword ?? input.recovery ?? Buffer.alloc(0));
    await assert.rejects(
      open(
        inputInfo(pin, managementBytes(pin, { ...q, operation: "different-op" }, "0".repeat(64))),
        sk,
      ),
    );
    const other = await suite.kem.deserializePrivateKey(Buffer.alloc(32, s.node === "A" ? 32 : 31));
    await assert.rejects(open(info, other));
  }
  const first = example(fixture.samples.find((s) => s.action === "wallet.verify-backup"));
  await assert.rejects(
    managementRequest(
      owner,
      fixture.pins.A,
      first,
      { password, recovery, encryptedPackage: Buffer.from("changed") },
      chain,
    ),
  );
  await assert.rejects(
    managementRequest(owner, fixture.pins.B, first, { password, recovery, encryptedPackage }, chain),
  );
});

test("a receipt cannot turn acceptance, another package or another MPC generation into completion", () => {
  const s = fixture.samples.find((s) => s.lookup && s.node === "B");
  const q = example(s),
    pin = fixture.pins.B,
    body = from64(s.body),
    query = "find-" + q.operation;
  const complete = s.receipts.find((r) => r.phase === "COMPLETED");
  const check = (r) => operationReceipt(r, pin, q, body, query);
  const direct = { ...complete, query_id: q.operation };
  assert.deepEqual(operationReceipt(direct, pin, q, body), direct);
  assert.throws(() => check(direct));
  assert.throws(() => check({ ...complete, phase: "ACCEPTED" }));
  assert.throws(() =>
    check({ ...complete, result: { ...complete.result, package_hash: "00".repeat(32) } }),
  );
  assert.throws(() =>
    check({ ...complete, result: { ...complete.result, config_id: "02".repeat(32) } }),
  );
  assert.throws(() => check({ ...complete, result: { ...complete.result, wallet_id: "W2" } }));
});

test("completed Local HD receipts require the artifact or checkpoint of that exact operation", () => {
  for (const s of fixture.samples.filter((s) => s.sealed_input && s.action !== "wallet.change-protector" && s.action.startsWith("wallet."))) {
    const q = example(s),
      pin = fixture.pins.A;
    const result = {
      "wallet.create": { creation_id: q.creation, wallet_id: "W1" },
      "wallet.backup": {
        wallet_id: "W1",
        package_hash: packageHash.toString("hex"),
        package: encryptedPackage.toString("base64"),
      },
      "wallet.verify-backup": {
        wallet_id: "W1",
        creation_id: q.creation,
        verification_id: q.verification,
        package_hash: packageHash.toString("hex"),
      },
      "wallet.unlock": { wallet_id: "W1", lease_issued: true },
      "wallet.verify-stored": {
        wallet_id: "W1",
        package_hash: packageHash.toString("hex"),
        config_id: "",
        state: "MISSING",
        checked_at: chain.issued,
      },
    }[q.action];
    const receipt = {
      version: 1,
      environment: "test",
      instance_id: "A",
      role: "local",
      operation_id: q.operation,
      query_id: q.operation,
      body_hash: s.body_hash,
      phase: "COMPLETED",
      result,
    };
    const read = (r) => operationReceipt(r, pin, q, from64(s.body));
    assert.deepEqual(read(receipt), receipt);
    assert.throws(() => read({ ...receipt, result: { ...result, unexpected: true } }));
    if (q.action === "wallet.backup")
      assert.throws(() =>
        read({
          ...receipt,
          result: { ...result, package: Buffer.from("substitute").toString("base64") },
        }),
      );
    if (q.action === "wallet.unlock")
      assert.throws(() => read({ ...receipt, result: { ...result, lease_issued: false } }));
  }
});
