import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { once } from "node:events";
import { mkdtemp, readFile, rm, stat, writeFile } from "node:fs/promises";
import http from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";
import { verifyChallenge } from "../dist/protocol/challenge.js";

const main = fileURLToPath(new URL("../dist/main.js", import.meta.url));

test("the CLI routes concurrent discovery, local journals and locks by explicit profile", async t => {
  const root = await mkdtemp(join(tmpdir(), "prof-"));
  const env = { ...process.env, XDG_DATA_HOME: root, XDG_CONFIG_HOME: root };
  const dir = join(root, "agent-wallet");
  const socket = join(root, "a.sock");
  const registered = new Map(), challenges = new Map();
  const server = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const body = JSON.parse(Buffer.concat(chunks));
    const { key_id } = body;
    const now = Date.now();
    const common = { version: 1, environment: "test", instance_id: "A", key_id };
    if (req.url === "/v1/agent/discovery:challenge") {
      const nonce = randomBytes(32);
      challenges.set(key_id, { environment: "test", instance: "A", keyId: Buffer.from(key_id, "hex"),
        issued: now, expires: now + 60000, nonce });
      res.end(JSON.stringify({ ...common, issued_at: now, expires_at: now + 60000, challenge: nonce.toString("base64") }));
      return;
    }
    assert.equal(req.url, "/v1/agent/discovery:list");
    const { public_key, wallet_id, mode } = registered.get(key_id);
    verifyChallenge(Buffer.from(public_key, "hex"), challenges.get(key_id),
      { kind: "wallet.discovery" }, Buffer.from(body.signature, "base64"), now);
    const wallet = { wallet_id, mode, agent_id: "agent-" + wallet_id, credential_version: "1",
      binding_version: "1", policy_version: "1", actions: ["wallet.read"], chains: [] };
    res.end(JSON.stringify({ ...common, observed_at: now, challenge: body.challenge, wallets: [wallet] }));
  });

  async function cli(args, exit = 0) {
    const password = args.includes("init") || args.includes("unlock");
    const input = password ? ["--passphrase-fd", "3"] : [];
    const child = spawn(process.execPath, [main, ...args, ...input, "--json"],
      { env, stdio: ["ignore","pipe","pipe",password ? "pipe" : "ignore"] });
    const done = once(child, "close");
    let stdout = "", stderr = "";
    child.stdout.on("data", chunk => stdout += chunk);
    child.stderr.on("data", chunk => stderr += chunk);
    if (password) child.stdio[3].end("fixture only\n");
    const [status] = await done;
    assert.equal(status, exit, args.join(" ") + " " + stderr);
    return JSON.parse(stdout);
  }
  const use = (name, ...args) => ["--profile", name, ...args];
  t.after(async () => {
    await Promise.allSettled(["personal", "business"].map(name => cli(use(name, "agent", "lock"))));
    server.close();
    await rm(root, { recursive: true, force: true });
  });
  server.listen(socket);
  await once(server, "listening");
  const original = await cli(["agent","init"]);
  await writeFile(join(dir, "config.json"), JSON.stringify({ version: 1, agentSocket: socket,
    defaults: { chain: "test" }, chains: { test: { chainId: "1", rpcUrl: "http://localhost" } } }), { mode: 0o600 });
  await cli(["agent","unlock"]);
  await cli(["profile","add","personal"]);
  assert.equal((await cli(["agent","status"])).key_id, original.key_id);
  const second = await cli(["profile","add","business"]);
  const names = ["personal", "business"];
  assert.deepEqual((await cli(["profile","list"])).profiles, names);
  for (const args of [["wallet","list"],["agent","lock"],["tx","resume"],["send","native"]]) {
    const failure = await cli(args, 2);
    assert.equal(failure.error.code, "PROFILE_REQUIRED");
    assert.deepEqual(failure.profiles, names);
  }
  assert.equal((await cli(use("unknown","agent","status"),2)).error.code, "PROFILE_NOT_FOUND");
  assert.equal((await cli(use("business","--profile","personal","agent","lock"),2)).error.code, "USAGE");
  const hd = await cli(use("business","agent","init"));
  assert.notEqual(hd.key_id, original.key_id);
  assert.equal((await cli(["profile","show","business"])).key_id, hd.key_id);
  await cli(use("business","agent","unlock"));
  registered.set(original.key_id, { ...original, wallet_id: "W1", mode: "mpc_2of2" });
  registered.set(hd.key_id, { ...hd, wallet_id: "HD", mode: "local_hd" });
  const views = await Promise.all(names.map(name => cli(use(name,"wallet","list"))));
  assert.deepEqual(views.map(v => [v.profile, v.wallets[0].wallet_id]), [["personal","W1"],["business","HD"]]);
  assert.equal((await cli(use("business","wallet","list","--wallet","W1"),1)).error.code, "WALLET_MISMATCH");
  for (const name of names) {
    const path = join(root, name + ".json");
    await writeFile(path, JSON.stringify(["function " + name + "()"]));
    await cli(use(name, "abi","import","--file",path,"--contract","0x" + "11".repeat(20)));
  }
  for (const home of [root, second.data_home]) assert.ok((await stat(join(home, "agent-wallet/requests.sqlite"))).isFile());
  const hdFile = join(second.data_home, "agent-wallet/identity.json");
  const saved = await readFile(hdFile);
  await rm(hdFile);
  assert.equal((await cli(use("business","agent","status"),1)).error.code, "IDENTITY_NOT_FOUND");
  await cli(use("business","agent","lock"));
  await writeFile(hdFile, saved, { mode: 0o600 });
  assert.equal((await cli(use("business","agent","status"))).locked, true);
  assert.equal((await cli(use("personal","agent","status"))).key_id, original.key_id);
});
