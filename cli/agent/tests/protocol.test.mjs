import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createPrivateKey } from "node:crypto";
import { agentDomain, agentMessage, digest, encode, decode, signRequest } from "../dist/protocol/wire.js";
import { proveBinding, verifyBinding } from "../dist/protocol/binding.js";
import { handoffBinding } from "../dist/commands/binding.js";
const corpus = name => JSON.parse(readFileSync(new URL("../../../protocol/testdata/" + name, import.meta.url)));
const signatures = corpus("v1/ed25519_v1.json");
const hex = value => Buffer.from(value, "hex");
const key = i => createPrivateKey({key:hex("302e020100300506032b657004220420" + signatures.keys[i].seedHex), format:"der", type:"pkcs8"});

test("ordinary and recovery handoffs require a distinct source and its KeyRef together", async () => {
  const base = ["--application", "APP3", "--environment", "test", "--instance", "A2", "--wallet", "W1"];
  for (const extra of [[], ["--recovery", "REC1"]]) {
    const args = [...base, ...extra];
    await assert.rejects(handoffBinding([...args, "--source-instance", "A"]), /USAGE/);
    await assert.rejects(handoffBinding([...args, "--key-ref", "K1"]), /USAGE/);
    await assert.rejects(handoffBinding([...args, "--source-instance", "A2", "--key-ref", "K1"]), /INVALID_PROTOCOL/);
  }
  await assert.rejects(handoffBinding([...base, "--recovery", "REC1"]), /USAGE/);
});

test("all canonical AgentRequest vectors and Ed25519 signatures", () => {
  for (const v of corpus("v1/canonical_messages_v1.json").vectors.filter(v => v.kind === "agent")) {
    const {header:h,agentId,replay:r,request:q} = v.input;
    const scope = {environment:h.environment,instance:h.resource.instanceId,wallet:h.resource.walletId,agent:agentId,credential:BigInt(h.credentialVersion)};
    const replay = {message:r.messageId,session:r.sessionId,sequence:BigInt(r.sequence),issued:Number(r.issuedAt),expires:Number(r.expiry),request:q.requestId,idempotency:q.idempotencyKey};
    const args = [h.bodyType, hex(h.bodyHashHex), replay];
    const raw = encode(agentMessage(scope,hex(h.keyIdHex),...args));
    assert.equal(raw.toString("hex"), v.messageCborHex);
    assert.equal(digest(agentDomain,raw).toString("hex"), v.signingHashHex);
    const signed = signatures.messages.find(m => m.name === v.name);
    assert.equal(signRequest(key(signed.keyIndex), scope,...args).toString("hex"), signed.signedCborHex);
  }
});
test("possession agrees byte-for-byte with Go/Python and rejects another target, domain, time and version", () => {
  const manifests = corpus("policy-manifest-v1/vectors.json").vectors;
  for (const v of corpus("policy-manifest-v1/binding_proofs.json").vectors) {
    const m = manifests.find(m => m.name === v.manifest);
    const raw = hex(m.cborHex), target = m.input;
    const issued = Number(v.issuedAt), expires = Number(v.expiry);
    const proof = proveBinding(key(1),raw,target,issued,expires);
    assert.equal(proof.toString("hex"), v.signedCborHex);
    assert.equal(verifyBinding(raw,target,proof,issued).manifest_hash,m.hashHex);
    for (const field of ["environment","instance","wallet"]) assert.throws(() => verifyBinding(raw,{...target,[field]:"other"},proof,issued));
    assert.throws(() => proveBinding(key(0),raw,target,issued,expires));
    assert.throws(() => verifyBinding(raw,target,proof,expires));
    const modified = decode(raw,262144);
    modified.get(12).set(4,2);
    if (!encode(modified).equals(raw)) assert.throws(() => verifyBinding(encode(modified),target,proof,issued));
    modified.delete(15);
    assert.throws(() => proveBinding(key(1),encode(modified),target,issued,expires));
    const changed = decode(proof,65536);
    changed.get(1).get(1).set(8,"wallet.read.v1");
    assert.throws(() => verifyBinding(raw,target,encode(changed),issued));
  }
});
