import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createPrivateKey } from "node:crypto";
import { challengeInput, signChallenge, verifyChallenge } from "../dist/protocol/challenge.js";
const load = name => JSON.parse(readFileSync(new URL("../../../protocol/testdata/"+name,import.meta.url)));
const hex = v => Buffer.from(v,"hex");
const seed = load("v1/ed25519_v1.json").keys[1].seedHex;
const key = createPrivateKey({format:"der",type:"pkcs8",key:hex("302e020100300506032b657004220420"+seed)});
for (const v of load("agent-challenge-v1/vectors.json")) {
  test(v.purpose+" challenge matches independent wire and rejects wrong context",()=>{
    const c = {...v,keyId:hex(v.keyId),nonce:hex(v.nonce)};
    const p = {kind:v.purpose,application:v.application};
    const {raw,hash} = challengeInput(c,p,v.issued);
    assert.equal(raw.toString("hex"),v.cbor);
    assert.equal(hash.toString("hex"),v.sha256);
    const sig = signChallenge(key,c,p,v.issued);
    assert.equal(sig.toString("hex"),v.signature);
    const check = (changed,purpose=p,now=v.issued) => verifyChallenge(hex(v.publicKey),{...c,...changed},purpose,sig,now);
    check({});
    for (const changed of [{instance:"B"},{environment:"prod"},{keyId:Buffer.alloc(32)},{nonce:Buffer.alloc(32)}]) assert.throws(()=>check(changed));
    assert.throws(()=>check({}, {kind:"agent.binding.v1",application:v.application}));
    assert.throws(()=>check({},p,c.expires));
    if (v.application) assert.throws(()=>check({}, {...p,application:"bind-W2"}));
  });
}

import { discoveryResult } from "../dist/protocol/discovery.js";
test("discovery proof and binding claim cannot cross purposes; public result has zero or one authorized wallet",()=>{
  const [claim,v] = load("agent-challenge-v1/vectors.json");
  const c = {...v,keyId:hex(v.keyId),nonce:hex(v.nonce)};
  assert.throws(()=>verifyChallenge(hex(v.publicKey),c,{kind:"wallet.discovery"},hex(claim.signature),v.issued));
  assert.throws(()=>verifyChallenge(hex(v.publicKey),c,{kind:"binding.claim",application:claim.application},hex(v.signature),v.issued));
  for (const sample of load("agent-challenge-v1/discovery.json")) {
    if (sample.ok) assert.deepEqual(discoveryResult(sample.response,c).wallets,sample.response.wallets);
    else assert.throws(()=>discoveryResult(sample.response,c),sample.name);
  }
});

test("wallet show distinguishes a verified lock from an unreachable peer", () => {
  const [, v] = load("agent-challenge-v1/vectors.json");
  const challenge = {...v, keyId: hex(v.keyId), nonce: hex(v.nonce)};
  const sample = load("agent-challenge-v1/discovery.json").find(x => x.ok && x.response.wallets.length);
  const local = {instance_state: "UNSEALED", wallet_state: "UNLOCKED", observed_at_ms: v.issued, wallet_expires_at_ms: v.expires};
  for (const wallet_state of ["LOCKED", "UNKNOWN"]) {
    const policy = {instance_state: wallet_state === "LOCKED" ? "UNSEALED" : "UNKNOWN", wallet_state};
    const wallet = {...sample.response.wallets[0], mode: "mpc_2of2", leases: {local, policy}};
    const [result] = discoveryResult({...sample.response, wallets: [wallet]}, challenge).wallets;
    assert.equal(result.leases.local.wallet_state, "UNLOCKED");
    assert.equal(result.leases.policy.wallet_state, wallet_state);
  }
});
