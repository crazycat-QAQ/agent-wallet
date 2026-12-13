import test from "node:test";
import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, verify } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { compilePolicy } from "../dist/protocol/policy-spec.js";
import { inspect, map } from "../dist/protocol/binding.js";
import { target } from "../dist/nodes/registry.js";

test("payment bindings default to own-cancel and preserve the reviewed mode on renewal", (t) => {
  const dir = mkdtempSync(join(tmpdir(), "cancel-policy-"));
  const config = process.env.XDG_CONFIG_HOME;
  process.env.XDG_CONFIG_HOME = dir;
  t.after(() => {
    if (config === undefined) delete process.env.XDG_CONFIG_HOME;
    else process.env.XDG_CONFIG_HOME = config;
    rmSync(dir, { recursive: true, force: true });
  });
  const node = JSON.stringify({ pin: { role: "local", instance_id: "A", environment: "test" } });
  writeFileSync(target("A"), node, { mode: 0o600 });
  const v = {
    identity: generateKeyPairSync("ed25519").privateKey,
    get: (key) => (key === "registration/A" ? createHash("sha256").update(node).digest("hex") : undefined),
  };
  const { environment, instance, wallet, policyVersion, previousHash, ...spec } = JSON.parse(
    readFileSync(new URL("../../../protocol/testdata/policy-manifest-v1/vectors.json", import.meta.url)),
  ).vectors[0].input;
  spec.agentPublicKey = Buffer.from(
    generateKeyPairSync("ed25519").publicKey.export({ format: "jwk" }).x,
    "base64url",
  ).toString("hex");
  const own = "transaction.cancel-own",
    grant = "transaction.nonce-repair.prepare";
  const send = ["transaction.confirm", "transaction.prepare"];
  const path = (name) => join(dir, name);
  function compile(name, scopes, options = {}) {
    writeFileSync(path("spec"), JSON.stringify({ ...spec, scopes }));
    const result = compilePolicy(v, "W1", {
      local: "A",
      spec: path("spec"),
      manifest: path(name),
      ...options,
    });
    const signed = map(Buffer.from(readFileSync(path(name), "utf8").trim(), "base64"))
      .get(12)
      .get(7);
    assert.deepEqual(signed, result.policy.scopes);
    return signed;
  }
  const defaultScopes = [own, ...send];
  assert.deepEqual(compile("default", send), defaultScopes);
  assert.deepEqual(compile("read", ["wallet.read"]), ["wallet.read"]);
  assert.deepEqual(compile("partial", ["transaction.confirm"]), ["transaction.confirm"]);
  const limited = ["transaction.confirm", grant, "transaction.prepare"];
  assert.deepEqual(compile("limited", defaultScopes, { "require-cancel-grant": true }), limited);
  assert.deepEqual(compile("renew", defaultScopes, { previous: path("limited") }), limited);
  assert.deepEqual(
    compile("enable", send, { previous: path("renew"), "allow-cancel-own": true }),
    defaultScopes,
  );
  assert.deepEqual(
    compile("disable", send, { previous: path("enable"), "require-cancel-grant": true }),
    limited,
  );
  assert.deepEqual(compile("upgrade-read", send, { previous: path("read") }), defaultScopes);
  assert.throws(
    () => compile("conflict", send, { "allow-cancel-own": true, "require-cancel-grant": true }),
    /INVALID_POLICY_SPEC/,
  );
  spec.bindingVersion = String(BigInt(spec.bindingVersion) + 1n);
  assert.deepEqual(compile("rebind", send, { previous: path("limited") }), defaultScopes);

  const newNode = {pin:{role:"local",instance_id:"A2",environment:"test"}};
  const raw = JSON.stringify(newNode), get = v.get, oldKeyRef=spec.keyRef;
  writeFileSync(target("A2"),raw,{mode:0o600});
  v.get = k => k==="registration/A2" ? createHash("sha256").update(raw).digest("hex") :
    k==="recovered-wallet/test/A2/W1" ? {source:"A",keyRef:oldKeyRef} : get(k);
  spec.agentStatus="REVOKED";
  compile("after-restore",send,{local:"A2",previous:path("rebind")});
  const original = readFileSync(path("after-restore"),"utf8").trim();
  const {manifest,digest,signManifest} = inspect(v,{wallet:"W1",manifest:original},newNode);
  const signed=map(signManifest());
  assert.deepEqual(signed.get(1),manifest);
  assert.deepEqual(signed.get(2),digest);
  assert.ok(verify(null,digest,v.identity,signed.get(3)));
  assert.equal(manifest.get(4),"A");
  assert.equal(manifest.get(12).get(6),"REVOKED");
  assert.equal(manifest.get(6),spec.keyRef);
  spec.keyRef="wrong-ref";
  assert.throws(()=>compile("wrong-ref",send,{local:"A2"}),/INVALID_POLICY_SPEC/);
});

test("source Sepolia templates compile for ETH and the ETH plus USDC upgrade",t=>{
  const dir=mkdtempSync(join(tmpdir(),"sepolia-policy-")),before=process.env.XDG_CONFIG_HOME;
  process.env.XDG_CONFIG_HOME=dir;
  t.after(()=>{if(before===undefined)delete process.env.XDG_CONFIG_HOME;else process.env.XDG_CONFIG_HOME=before;rmSync(dir,{recursive:true,force:true});});
  const node=JSON.stringify({pin:{role:"local",instance_id:"A",environment:"sepolia"}});
  writeFileSync(target("A"),node,{mode:0o600});
  const v={identity:generateKeyPairSync("ed25519").privateKey,get:k=>k==="registration/A"?createHash("sha256").update(node).digest("hex"):undefined};
  const pub=Buffer.from(generateKeyPairSync("ed25519").publicKey.export({format:"jwk"}).x,"base64url").toString("hex");
  let previous;
  for(const kind of ["eth-only","eth-usdc"]){
    const spec=JSON.parse(readFileSync(new URL("../../../examples/docker-sepolia/sepolia-"+kind+".example.json",import.meta.url)));
    Object.assign(spec,{keyRef:"W1",agentPublicKey:pub,notBefore:"1800000000000",expiresAt:"1800086400000"});
    spec.rules.chains[0].recipients=["11".repeat(20)];
    assert.equal(spec.rules.chains[0].tokens.length,previous?1:0);
    const file=join(dir,"spec.json"),manifest=join(dir,kind+".b64");
    writeFileSync(file,JSON.stringify(spec));
    const result=compilePolicy(v,"W1",{local:"A",spec:file,manifest,...(previous?{previous}:{"require-cancel-grant":true})});
    assert.ok(!result.policy.scopes.includes("transaction.cancel-own"));
    if (kind === "eth-usdc") {
      const bad="0xfb6916095ca1df60bB79Ce92cE3Ea74c37c5d359";
      for(const key of ["recipients","denied","trusted","tokens"]){
        const broken=structuredClone(spec), chain=broken.rules.chains[0];
        if(key==="tokens")chain.tokens[0].contract=bad;
        else chain[key]=[bad.slice(2)];
        writeFileSync(file,JSON.stringify(broken));
        assert.throws(()=>compilePolicy(v,"W1",{local:"A",spec:file,manifest:join(dir,"bad")}),/INVALID_POLICY_ADDRESS_CHECKSUM/);
      }
    }
    previous=manifest;
  }
});
