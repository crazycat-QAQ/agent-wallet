// All key material here belongs to an isolated test pair.
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { mock } from "node:test";
import { syncBuiltinESMExports } from "node:module";
import { readFileSync, writeFileSync, mkdirSync, openSync, closeSync } from "node:fs";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { fields, encode, hash, zero, signCommand } from "../../owner/dist/protocol/wire.js";
import { Vault } from "../../owner/dist/state/vault.js";
import { target } from "../../owner/dist/nodes/registry.js";
import { post } from "../../owner/dist/nodes/transport.js";
import { createEnvelope } from "../../agent/dist/identity/envelope.js";

process.umask(0o077);
const f = JSON.parse(readFileSync(process.argv[2])),
  root = process.env.XDG_DATA_HOME;
const pass = Buffer.from("test-only-owner-pass"),
  pw = Buffer.from("test-only-W1-password");
function fixture(seed) {
  const key = crypto.createPrivateKey({
    key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), Buffer.alloc(32, seed)]),
    format: "der",
    type: "pkcs8",
  });
  mock.method(crypto, "generateKeyPairSync", () => ({ privateKey: key }));
  syncBuiltinESMExports();
  return key;
}
function restore() {
  mock.restoreAll();
  syncBuiltinESMExports();
}
fixture(43);
const v = new Vault(pass, true);
restore();
const nodes = f.nodes.map((n, i) => {
  const reg = { pin: n.pin, endpoint: n.url, ca: readFileSync(n.ca, "utf8") },
    alias = i ? "B" : "A",
    raw = JSON.stringify(reg);
  writeFileSync(target(alias), raw);
  v.set("registration/" + alias, crypto.createHash("sha256").update(raw).digest("hex"));
  v.set("head/" + n.pin.environment + "/" + n.pin.instance_id, { sequence: n.sequence, hash: n.hash });
  return reg;
});
const pin = nodes[0].pin;
const k1 = fixture(44),
  env = createEnvelope(pass);
restore();
const pub = Buffer.from(crypto.createPublicKey(k1).export({ format: "jwk" }).x, "base64url");
const dir = join(root, "agent-wallet");
mkdirSync(dir);
writeFileSync(join(dir, "identity.json"), env.serialized);
writeFileSync(
  join(dir, "config.json"),
  JSON.stringify({
    version: 1,
    agentSocket: f.socket,
    defaults: { chain: "dev" },
    chains: { dev: { chainId: "1", rpcUrl: "http://localhost" } },
  }),
);
writeFileSync(join(root, "p"), pass);
writeFileSync(join(root, "w"), pw);
writeFileSync(
  join(root, "drop.mjs"),
  'import https from "node:https";const real=https.request;https.request=function(o,cb){if(o.path!=="/v1/admin/wallets:create")return real.call(this,o,cb);return real.call(this,o,res=>{res.resume();res.on("end",()=>process.exit(res.statusCode===200?91:92))});};',
);
function run(which, args, preload) {
  const a = openSync(join(root, "p"), "r"),
    b = openSync(join(root, "w"), "r");
  try {
    const cmd = spawnSync(
      process.execPath,
      [
        ...(preload ? ["--import", join(root, preload)] : []),
        fileURLToPath(new URL("../../" + which + "/dist/main.js", import.meta.url)),
        ...args,
        "--passphrase-fd",
        "3",
        ...(which === "agent" ? ["--json"] : []),
      ],
      { stdio: ["ignore", "pipe", "pipe", a, b] },
    );
    assert.equal(cmd.status, preload ? 91 : 0, JSON.stringify(args) + " " + cmd.stderr);
    return !preload && JSON.parse(cmd.stdout);
  } finally {
    closeSync(a);
    closeSync(b);
  }
}
const owner = (...args) => run("owner", args),
  local = (cmd, id, ...args) => owner("local", cmd, id, "--local", "A", ...args);
const status = (id) => local("status", id);
const original = (id) =>
  v.get("local-operation/" + pin.environment + "/" + pin.instance_id + "/" + id).packet;
run(
  "owner",
  ["local", "create", "C1", "--local", "A", "--creation", "creation-w1", "--password-a-fd", "4", "--remember-a"],
  "drop.mjs",
);
const created = status("C1");
assert.equal(created.phase, "COMPLETED");
const wallet = created.result.wallet_id;
assert.equal(local("create", "C1", "--creation", "creation-w1").result.wallet_id, wallet);
const createPacket = original("C1");
assert.equal((await post(nodes[0], "/v1/admin/wallets:create", createPacket)).result.wallet_id, wallet);
await assert.rejects(post(nodes[1], "/v1/admin/wallets:create", createPacket));
await assert.rejects(
  post(nodes[0], "/v1/admin/wallets:create", { ...createPacket, password: pw.toString("base64") }),
);
const changed = Buffer.from(createPacket.sealed_input, "base64");
changed[changed.length - 1] ^= 1;
await assert.rejects(
  post(nodes[0], "/v1/admin/wallets:create", { ...createPacket, sealed_input: changed.toString("base64") }),
);
const view = (id) => local("show", id, "--wallet", wallet).wallet;
const initial = view("v1");
assert.equal(initial.creation_id, "creation-w1");
const at = (version) => ["--wallet", wallet, "--wallet-version", String(version), "--password-a-fd", "4"];
const backup = local("backup", "P1", ...at(initial.version));
assert.equal(backup.phase, "COMPLETED");
assert.deepEqual(status("P1").result, backup.result);
// A failed verification cannot unlock activation or inherit the success of a later operation.
const recovery = v.readRecoveryKey(pin, wallet, "P1");
v.saveRecoveryKey(pin, wallet, "P1", crypto.randomBytes(32));
try {
  assert.throws(
    () =>
      local(
        "verify",
        "bad-V1",
        ...at(initial.version),
        "--creation",
        "creation-w1",
        "--verification",
        "first-verify",
        "--backup-operation",
        "P1",
      ),
    /NODE_REJECTED/,
  );
  assert.equal(status("bad-V1").phase, "ACCEPTED");
} finally {
  v.saveRecoveryKey(pin, wallet, "P1", recovery);
  recovery.fill(0);
}
const head = v.get("head/" + pin.environment + "/" + pin.instance_id),
  earlyID = "premature-activation";
const domain = "agent-wallet/local-management-body/v1";
const raw = encode(
  fields(
    domain,
    1,
    "wallet.activate",
    pin.environment,
    pin.instance_id,
    wallet,
    earlyID,
    "creation-w1",
    "",
    initial.version,
    0,
    "",
    Buffer.alloc(33),
    zero,
    Buffer.alloc(32, 9),
    Buffer.from(backup.result.package_hash, "hex"),
    "first-verify",
  ),
);
const now = Date.now();
const { proof } = signCommand(v.identity, {
  env: pin.environment,
  instance: pin.instance_id,
  wallet,
  operation: earlyID,
  type: "wallet.activate.v1",
  digest: hash(domain + "\0", raw),
  sequence: head.sequence + 1,
  previous: Buffer.from(head.hash, "hex"),
  issued: now,
  expires: now + 60000,
});
await assert.rejects(
  post(nodes[0], "/v1/admin/wallets/" + wallet + ":prepare-activation", {
    body: raw.toString("base64"),
    proof,
  }),
  /NODE_REJECTED/,
);
assert.equal(view("still-unverified").version, initial.version);
const verified = local(
  "verify",
  "V1",
  ...at(initial.version),
  "--creation",
  "creation-w1",
  "--verification",
  "first-verify",
  "--backup-operation",
  "P1",
);
assert.equal(verified.result.package_hash, backup.result.package_hash);
assert.equal(status("bad-V1").phase, "ACCEPTED");
const ready = view("v2");
const reference = JSON.parse(
  readFileSync(new URL("../../../protocol/testdata/policy-manifest-v1/vectors.json", import.meta.url)),
).vectors[0].input;
const { environment, instance, wallet: unused, policyVersion, previousHash, ...spec } = reference;
Object.assign(spec, {
  keyRef: ready.key_ref,
  agentPublicKey: pub.toString("hex"),
  notBefore: String(Date.now() - 5000),
  expiresAt: String(Date.now() + 900000),
});
const input = join(root, "spec.json"),
  manifest = join(root, "w1.b64");
writeFileSync(input, JSON.stringify(spec));
owner("policy", "compile", wallet, "--local", "A", "--spec", input, "--manifest", manifest);
owner("binding", "draft", "APP1", "--local", "A", "--wallet", wallet, "--manifest", manifest);
run("agent", [
  "agent",
  "prove-binding",
  "--application",
  "APP1",
  "--environment",
  pin.environment,
  "--instance",
  pin.instance_id,
  "--wallet",
  wallet,
]);
owner(
  "binding",
  "draft",
  "APP1",
  "--wait-install",
  "--creation",
  "creation-w1",
  "--verification",
  "first-verify",
  "--wallet-version",
  String(ready.version),
  "--package-hash",
  verified.result.package_hash,
);
const { localHD } = await import("../../owner/dist/wallets/local-hd.js");
const https = (await import("node:https")).default;
const request = https.request;
const protector = mock.method(https, "request", function (options, ...args) {
  if (options.path.endsWith(":protector-status")) throw Error("TEST_PROTECTOR_UNAVAILABLE");
  return request.call(this, options, ...args);
});
const credential = "wallet-password/" + pin.environment + "/" + pin.instance_id + "/" + wallet;
try {
  const snapshot = await localHD(v, "show", "pending-password-version", { local: "A", wallet });
  assert.equal(snapshot.wallet.state, "ACTIVE");
  assert.deepEqual(snapshot.password_check, { state: "PENDING", reason: "TEST_PROTECTOR_UNAVAILABLE" });
  assert.equal(v.get(credential), undefined);
} finally { protector.mock.restore(); }
const active = view("v3");
assert.equal(active.state, "ACTIVE");
assert.equal(v.get(credential).version, "1");
// The Owner stopped after saving an unlock but before sending anything.
// Backdate that subprocess's clock so A really observes an expired original.
writeFileSync(join(root, "before-send.mjs"), `
  import https from "node:https";
  const clock = Date.now;
  Date.now = () => clock() - 301000;
  const request = https.request;
  https.request = function (options, ...args) {
    if (options.path === "/v1/admin/operations:read") process.exit(91);
    return request.call(this, options, ...args);
  };
`);
run("owner", ["local", "unlock", "lost-U", "--local", "A", ...at(active.version), "--seconds", "2"], "before-send.mjs");
assert.equal(view("before-recovery").unlocked, false);
const absent = status("lost-U");
assert.equal(absent.phase, "UNOBSERVED");
assert.equal(absent.next_action, "use_new_operation_id");
assert.throws(() => local("unlock", "lost-U"), /LOCAL_OPERATION_EXPIRED_USE_NEW_ID/);
const issued = local("unlock", "U1", ...at(active.version), "--seconds", "2");
assert.equal(issued.result.lease_issued, true);
assert.equal(view("v4").unlocked, true);
assert.equal(status("lost-U").next_action, "use_new_operation_id");
await new Promise((r) => setTimeout(r, 2300));
assert.equal(status("U1").result.lease_issued, true);
assert.equal(
  (await post(nodes[0], "/v1/admin/wallets/" + wallet + ":unlock", original("U1"))).phase,
  "COMPLETED",
);
assert.equal(view("v5").unlocked, false);
assert.equal(run("agent", ["wallet", "list"]).wallets[0].wallet_id, wallet);

// Owner 01.3 uses the current wrapper version independently of wallet metadata.
const { managementRequest, operationLookup, operationReceipt } =
  await import("../../owner/dist/protocol/remote-management.js");
const change = { action: "wallet.change-protector", wallet, operation: "change-A", expectedWrapperVersion: 1 };
const changeHead = v.get("head/" + pin.environment + "/" + pin.instance_id);
const clock = { issued: Date.now() - 1000, expires: Date.now() + 120000 };
const chain = { ...clock, sequence: Number(changeHead.sequence) + 1, previous: Buffer.from(changeHead.hash, "hex") };
const changePath = "/v1/admin/wallets/" + wallet + ":change-protector";
const nextPassword = Buffer.alloc(1024, 78);
try {
  const make = (old, next, q = change) => managementRequest(v.identity, pin, q, { password: old, newPassword: next }, chain);
  const wrong = await make(nextPassword, pw);
  await assert.rejects(post(nodes[0], changePath, wrong));
  await assert.rejects(post(nodes[0], changePath, await make(pw, nextPassword, { ...change, expectedWrapperVersion: 2 })));
  const packet = await make(pw, nextPassword);
  const raw = Buffer.from(packet.body, "base64");
  await assert.rejects(post(nodes[1], changePath, packet));
  const saved = await post(nodes[0], changePath, packet);
  assert.equal(operationReceipt(saved, pin, change, raw).result.applied_version, "2");
  const query = "find-change-A";
  const read = await post(nodes[0], "/v1/admin/operations:read", operationLookup(v.identity, pin, change, raw, query, clock));
  assert.deepEqual(operationReceipt(read, pin, change, raw, query).result, saved.result);
  assert.deepEqual((await post(nodes[0], changePath, packet)).result, saved.result);
  const signed = (await import("../../owner/dist/protocol/binding.js")).map(Buffer.from(packet.proof,"base64")).get(1);
  v.set("head/" + pin.environment + "/" + pin.instance_id, {sequence:chain.sequence,hash:hash("agent-wallet/owner-command/v1",encode(signed)).toString("hex")});
  const params=["wallet","change-password",wallet,"--node","A","--operation"];
  const runChange=(operation,old,newer,policy,drop=false)=>{
    const files=[["owner-pass-input",pass],["old-input",old],["new-input",newer]];
    const fds=files.map(([file,bytes])=>{const path=join(root,file);writeFileSync(path,bytes);return openSync(path,"r")});
    try{
      const args=[...(drop?["--import",join(root,"drop-change.mjs")]:[]),fileURLToPath(new URL("../../owner/dist/main.js",import.meta.url)),...params,operation,policy,"--passphrase-fd","3","--old-password-fd","4","--new-password-fd","5"];
      const proc=spawnSync(process.execPath,args,{stdio:["ignore","pipe","pipe",...fds]});
      assert.equal(proc.status,drop?91:0,proc.stderr.toString());
      if(!drop)return JSON.parse(proc.stdout);
    } finally {fds.forEach(closeSync)}
  };
  writeFileSync(join(root,"drop-change.mjs"),readFileSync(join(root,"drop.mjs"),"utf8").replace('o.path!=="/v1/admin/wallets:create"','!o.path.endsWith(":change-protector")'));
  runChange("P2",nextPassword,pw,"--remember",true);
  assert.equal(owner("wallet","password-status",wallet,"--node","A","--operation","P2").result.current_version,"3");
  const unlock=(op)=>local("unlock",op,"--wallet",wallet,"--wallet-version",String(active.version),"--seconds","2");
  assert.equal(unlock("U2").result.lease_issued,true);
  const renewLease=()=>owner("wallet","renew-lease",wallet,"--node","A","--operation","lease-next","--wallet-version",String(active.version),"--seconds","10");
  const leased=renewLease();assert.ok(leased.expires_at>Date.now());assert.equal(renewLease().expires_at,leased.expires_at);
  assert.equal(runChange("P3",pw,Buffer.from("once-only-candidate"),"--once").result.applied_version,"4");
  assert.throws(()=>unlock("U3"),/UNLOCK_REQUIRED/);
  assert.equal(owner("wallet","password-status",wallet,"--node","A","--operation","P2").result.current_version,"4");
  assert.throws(()=>unlock("U4"),/UNLOCK_REQUIRED/);
  await assert.rejects(post(nodes[0], changePath, wrong));
  const {backupCheck}=await import("./backup_check.mjs");
  const recoveryKey=v.readRecoveryKey(pin,wallet,"P1");
  try{await backupCheck(v,"A",wallet,active.version,backup.result.package_hash,undefined,recoveryKey);}finally{recoveryKey.fill(0);}
  const storedArgs=["--node","A","--wallet-version",String(active.version),"--backup-operation","P1","--operation","daily-check"];
  const verified=owner("wallet","verify-backup",wallet,...storedArgs);
  assert.equal(verified.nodes[0].result?.result?.state,"VERIFIED",JSON.stringify(verified));
  assert.equal(owner("wallet","backup-status",wallet,"--node","A","--operation","daily-check").nodes[0].result.result.checked_at,verified.nodes[0].result.result.checked_at);
  assert.equal(owner("wallet","backup-health",wallet,...storedArgs).nodes[0].result.health.state,"HEALTHY");
  const expiry=String(Date.now()+3600000);
  const renewPolicy=()=>owner("policy","renew",wallet,"--local","A","--operation","extend-k1","--expires-at",expiry);
  const policy=renewPolicy();assert.equal(policy.state,"COMPLETE",JSON.stringify(policy));assert.equal(renewPolicy().manifest_hash,policy.manifest_hash);
  // This Owner manages only A. Lose the successful rotation reply before saving the head.
  v.remove("registration/B");
  writeFileSync(join(root,"drop-rotation.mjs"),readFileSync(join(root,"drop.mjs"),"utf8").replace("/v1/admin/wallets:create","/v1/admin/owner:rotate"));
  run("owner",["owner","rotate","O2"],"drop-rotation.mjs");
  const rotation=owner("owner","rotate","O2");
  assert.deepEqual(rotation.nodes,[{alias:"A",state:"VERIFIED",owner_version:"2"}]);
  await assert.rejects(post(nodes[0],changePath,packet));
} finally {
  nextPassword.fill(0);
  v.close();
}
