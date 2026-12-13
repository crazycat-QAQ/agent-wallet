// Isolated fixture identities and pinned TLS endpoints. Each command runs in a new process.
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { mock } from "node:test";
import { syncBuiltinESMExports } from "node:module";
import { mkdirSync, writeFileSync, openSync, closeSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { spawn, spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { map } from "../../owner/dist/protocol/binding.js";
import { Vault } from "../../owner/dist/state/vault.js";
import { target } from "../../owner/dist/nodes/registry.js";
import { createEnvelope } from "../../agent/dist/identity/envelope.js";

process.umask(0o077);
const [file, stage] = process.argv.slice(2),
  f = JSON.parse(readFileSync(file)),
  root = process.env.XDG_DATA_HOME;
const pass = Buffer.from("test-use-only-passphrase"),
  app = "w1-binding";
function fixtureKey(seed) {
  const key = crypto.createPrivateKey({
    format: "der",
    type: "pkcs8",
    key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), Buffer.alloc(32, seed)]),
  });
  mock.method(crypto, "generateKeyPairSync", () => ({ privateKey: key }));
  syncBuiltinESMExports();
}
function run(which, args, drop = false, wait = false) {
  const prefix = process.env.WALLET_BINDING_CLI_PREFIX;
  const entry = prefix
    ? join(prefix, "node_modules", which === "owner" ? "wallet-owner" : "wallet-cli", "dist", "main.js")
    : fileURLToPath(new URL("../../" + which + "/dist/main.js", import.meta.url));
  const fd = openSync(join(root, "test-pass"), "r");
  const cp = (wait ? spawn : spawnSync)(
    process.execPath,
    [
      ...(drop ? ["--import", join(root, "drop.mjs")] : []),
      entry,
      ...args,
      "--passphrase-fd",
      "3",
      ...(which === "agent" ? ["--json"] : []),
    ],
    { stdio: ["ignore", "pipe", "pipe", fd] },
  );
  closeSync(fd);
  if (wait) return cp;
  if (drop) {
    assert.equal(cp.status, 91, cp.stderr.toString());
    return;
  }
  assert.equal(cp.status, 0, JSON.stringify(args) + " " + cp.stderr + " " + cp.stdout);
  return JSON.parse(cp.stdout);
}
const draftArgs = [
  "binding",
  "draft",
  app,
  "--local",
  "A",
  "--wallet",
  f.wallet,
  "--manifest",
  join(root, "manifest.b64"),
  ...(f.pair
    ? ["--policy", "B", "--pair", f.pair]
    : [
        "--creation",
        f.creation,
        "--verification",
        "backup-verification",
        "--wallet-version",
        String(f.version),
        "--package-hash",
        f.package,
      ]),
  "--wait-install",
];
const owner = (cmd, ...rest) => run("owner", ["binding", cmd, app, ...rest]);
const agent = (...args) => run("agent", args);
if (stage === "rotate") {
  const result = run("owner", ["owner", "rotate", "change-management-key"]);
  assert.equal(result.state, "COMPLETE", JSON.stringify(result));
  assert.equal(owner("status").phase, "COMMITTED");
  const spec = join(root, "policy.json"), output = join(root, "new-owner.b64");
  const updated = JSON.parse(readFileSync(spec));
  updated.ownerVersion = "2"; writeFileSync(spec, JSON.stringify(updated));
  run("owner", ["policy", "compile", f.wallet, "--local", "A", "--spec", spec, "--previous", join(root, "manifest.b64"), "--manifest", output]);
  const compiled = map(Buffer.from(readFileSync(output, "utf8").trim(), "base64"));
  assert.equal(compiled.get(10), 2);
  assert.notDeepEqual(compiled.get(11), map(Buffer.from(f.manifest, "base64")).get(11));
} else if (stage === "renew-local") {
    const compiled = map(Buffer.from(readFileSync(join(root, "new-owner.b64"), "utf8").trim(), "base64"));
    const renewed = run("owner", ["policy", "renew", f.wallet, "--local", "A", "--operation", "renew-revoked",
      "--expires-at", String(Number(compiled.get(14)) + 600000)]);
    assert.equal(renewed.state, "COMPLETE");
    assert.equal(renewed.policy_version, "4");
    assert.throws(() => agent("wallet", "list"), /NO_READABLE_WALLET/);
} else if (["extend", "extended", "extend-rotated", "extended-rotated"].includes(stage)) {
  const rotated = stage.endsWith("-rotated");
  const args = ["policy", "renew", f.wallet, "--local", "A", "--policy", "B", "--pair", f.pair,
    "--operation", rotated ? "extend-after-rotation" : "extend-k1", "--expires-at", String(Number(map(Buffer.from(f.manifest, "base64")).get(14)) + (rotated ? 1200000 : 600000))];
  const result = run("owner", args);
  assert.equal(result.state, stage.startsWith("extended") ? "COMPLETE" : "AWAITING_LOCAL_SYNC");
  assert.equal(result.policy_version, rotated ? "3" : "2");
} else if (stage === "list") {
  assert.equal(agent("wallet", "list").wallets[0].wallet_id, f.wallet);
} else if (stage === "renew") {
  const status = owner("status");
  assert.equal(status.phase, "UNOBSERVED");
  assert.equal(status.original_expired, true);
  const child = run("owner", draftArgs, false, true);
  let stderr = "",
    stdout = "";
  child.stdout.on("data", (b) => (stdout += b));
  const done = new Promise((resolve) => child.once("close", resolve));
  try {
    await new Promise((resolve, reject) => {
      child.stderr.on("data", (b) => {
        stderr += b;
        if (stderr.includes("AGENT_PROOF_RENEWAL_REQUIRED")) resolve();
      });
      child.once("close", () => reject(Error(stderr)));
    });
    agent(
      "agent",
      "prove-binding",
      "--application",
      app,
      "--environment",
      f.env,
      "--instance",
      f.nodes[0].instance,
      "--wallet",
      f.wallet,
    );
    assert.equal(await done, 0, stderr);
    assert.equal(JSON.parse(stdout).state, "POLICY_INSTALLED");
  } finally {
    child.kill();
  }
} else if (stage === "resume") {
  assert.equal(owner("status").phase, "COMMITTED");
  const result = run("owner", draftArgs);
  assert.equal(result.state, "POLICY_INSTALLED");
} else {
  fixtureKey(43);
  const v = new Vault(pass, true);
  for (const n of f.nodes) {
    const r = JSON.stringify({
      pin: { role: n.role, environment: f.env, instance_id: n.instance },
      endpoint: n.url,
      ca: readFileSync(n.ca, "utf8"),
    });
    writeFileSync(target(n.alias), r, { mode: 0o600 });
    v.set("registration/" + n.alias, crypto.createHash("sha256").update(r).digest("hex"));
    v.set("head/" + f.env + "/" + n.instance, { sequence: n.sequence, hash: n.hash });
  }
  v.close();
  mock.restoreAll();
  syncBuiltinESMExports();
  fixtureKey(44);
  const envelope = createEnvelope(pass);
  mock.restoreAll();
  syncBuiltinESMExports();
  const dir = join(root, "agent-wallet");
  mkdirSync(dir, { mode: 0o700 });
  writeFileSync(join(dir, "identity.json"), envelope.serialized, { mode: 0o600 });
  writeFileSync(
    join(dir, "config.json"),
    JSON.stringify({
      version: 1,
      agentSocket: f.socket,
      defaults: { chain: "dev" },
      chains: { dev: { chainId: "1", rpcUrl: "http://localhost" } },
    }),
    { mode: 0o600 },
  );
  writeFileSync(join(root, "test-pass"), pass, { mode: 0o600 });
  const manifest = join(root, "manifest.b64");
  const baseline = map(Buffer.from(f.manifest, "base64"));
  const reference = JSON.parse(
    readFileSync(new URL("../../../protocol/testdata/policy-manifest-v1/vectors.json", import.meta.url)),
  ).vectors[0].input;
  const { environment, instance, wallet, policyVersion, previousHash, ...spec } = reference;
  Object.assign(spec, {
    keyRef: baseline.get(6),
    agentID: "mpc-agent",
    agentPublicKey: baseline.get(12).get(2).toString("hex"),
    notBefore: String(baseline.get(13)),
    expiresAt: String(baseline.get(14)),
  });
  spec.rules.count = String(Number(spec.rules.count) + 1);
  const specFile = join(root, "policy.json");
  const compile = (file, extra = []) =>
    run("owner", [
      "policy",
      "compile",
      f.wallet,
      "--local",
      "A",
      "--spec",
      specFile,
      "--manifest",
      file,
      ...extra,
    ]);
  writeFileSync(specFile, JSON.stringify(spec));
  compile(manifest);
  assert.equal(readFileSync(manifest, "utf8").trim(), f.manifest);
  if (!f.pair) {
    const short = join(root, "short.b64");
    writeFileSync(specFile, JSON.stringify({ ...spec, expiresAt: String(Date.now() + 5500) }));
    compile(short);
    const expired = run(
      "owner",
      [
        "binding",
        "draft",
        "unused-app",
        "--local",
        "A",
        "--wallet",
        f.wallet,
        "--manifest",
        short,
        "--wait-install",
      ],
      false,
      true,
    );
    let stderr = "";
    expired.stderr.on("data", (b) => (stderr += b));
    assert.equal(await new Promise((r) => expired.on("close", r)), 1);
    assert.match(stderr, /BINDING_DRAFT_EXPIRED/);
    assert.deepEqual(agent("wallet", "list").wallets, []);
  }
  if (f.pair) {
    // Discard the B HTTPS response after its application has committed the install.
    writeFileSync(
      join(root, "drop.mjs"),
      `import https from "node:https";
const request=https.request;https.request=function(options,cb){if(options.port!=="${new URL(f.nodes[1].url).port}")return request.call(this,options,cb);${f.undelivered ? "process.exit(91);" : ""}return request.call(this,options,res=>{res.resume();res.once("end",()=>process.exit(res.statusCode===200?91:0));});};`,
    );
  }
  const child = run("owner", draftArgs, !!f.pair && !f.clean, true);
  let stderr = "",
    stdout = "";
  child.stdout.on("data", (b) => (stdout += b));
  const done = new Promise((resolve) => child.once("close", resolve));
  try {
    await new Promise((resolve, reject) => {
      child.stderr.on("data", (b) => {
        stderr += b;
        if (stderr.includes("WAITING_FOR_PROOF")) resolve();
      });
      child.once("close", () => reject(Error("wait exited early: " + stderr)));
    });
    assert.deepEqual(agent("wallet", "list").wallets, []);
    await new Promise((resolve) => setTimeout(resolve, 61_000));
    agent(
      "agent",
      "prove-binding",
      "--application",
      app,
      "--environment",
      f.env,
      "--instance",
      f.nodes[0].instance,
      "--wallet",
      f.wallet,
    );
    assert.equal(await done, f.pair && !f.clean ? 91 : 0, stderr + stdout);
    if (!f.pair) {
      assert.equal(owner("status").phase, "COMMITTED");
      assert.equal(agent("wallet", "show").wallet.wallet_id, f.wallet);
      const k1 = readFileSync(join(dir, "identity.json"));
      fixtureKey(45);
      const k2 = createEnvelope(pass);
      mock.restoreAll();
      syncBuiltinESMExports();
      const newKey = crypto
        .createPublicKey(
          crypto.createPrivateKey({
            key: Buffer.concat([
              Buffer.from("302e020100300506032b657004220420", "hex"),
              Buffer.alloc(32, 45),
            ]),
            type: "pkcs8",
            format: "der",
          }),
        )
        .export({ format: "jwk" });
      Object.assign(spec, {
        agentPublicKey: Buffer.from(newKey.x, "base64url").toString("hex"),
        agentVersion: "2",
        bindingVersion: "2",
      });
      const rotation = join(root, "k2.b64");
      writeFileSync(specFile, JSON.stringify(spec));
      compile(rotation, ["--previous", manifest]);
      run("owner", [
        "binding",
        "draft",
        "replace-k1",
        "--local",
        "A",
        "--wallet",
        f.wallet,
        "--manifest",
        rotation,
      ]);
      writeFileSync(join(dir, "identity.json"), k2.serialized);
      agent(
        "agent",
        "prove-binding",
        "--application",
        "replace-k1",
        "--environment",
        f.env,
        "--instance",
        f.nodes[0].instance,
        "--wallet",
        f.wallet,
      );
      run("owner", ["binding", "draft", "replace-k1", "--wait-install"]);
      assert.equal(agent("wallet", "show").wallet.wallet_id, f.wallet);
      writeFileSync(join(dir, "identity.json"), k1);
      assert.deepEqual(agent("wallet", "list").wallets, []);
      writeFileSync(join(dir, "identity.json"), k2.serialized);
      const revoked = join(root, "revoked.b64");
      writeFileSync(specFile, JSON.stringify({ ...spec, agentStatus: "REVOKED" }));
      compile(revoked, ["--previous", rotation]);
      run("owner", [
        "policy",
        "apply",
        "revoke-k2",
        "--local",
        "A",
        "--wallet",
        f.wallet,
        "--manifest",
        revoked,
      ]);
      assert.deepEqual(agent("wallet", "list").wallets, []);
      const configPath = join(dir, "config.json");
      const config = JSON.parse(readFileSync(configPath, "utf8"));
      writeFileSync(configPath, JSON.stringify({ ...config, expectedWalletId: f.wallet }));
      assert.throws(() => agent("wallet", "list"), /NO_READABLE_WALLET/);
    }
  } finally {
    child.kill();
  }
}
