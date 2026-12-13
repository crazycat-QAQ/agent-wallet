import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { createPrivateKey } from "node:crypto";
import { chmod, lstat, mkdir, mkdtemp, readFile, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";
import { publicIdentity } from "../dist/identity/envelope.js";

const main = fileURLToPath(new URL("../dist/main.js", import.meta.url));
const password = "test-passphrase-canary";
function start(dir, command, withFd = true, nodeArgs = []) {
  return spawn(process.execPath, [...nodeArgs, main, "agent", command, "--json", ...(withFd ? ["--passphrase-fd", "3"] : [])],
    {env: {...process.env, XDG_DATA_HOME:dir}, stdio:["ignore","pipe","pipe",withFd ? "pipe" : "ignore"]});
}
async function invoke(dir, command, pass = password, withFd = true) {
  const child = start(dir,command,withFd);
  const done = once(child,"close");
  let stdout = "", stderr = "";
  child.stdout.on("data", chunk => stdout += chunk);
  child.stderr.on("data", chunk => stderr += chunk);
  if (withFd) child.stdio[3].end(pass + "\n");
  const [exit] = await done;
  assert.equal((stdout + stderr).includes(pass),false);
  return {exit,body:JSON.parse(stdout)};
}

test("public key and Key ID match all walletd Ed25519 vectors", async () => {
  const vectors = new URL("../../../protocol/testdata/v1/ed25519_v1.json", import.meta.url);
  for (const sample of JSON.parse(await readFile(vectors,"utf8")).keys) {
    const pkcs8 = Buffer.from("302e020100300506032b657004220420" + sample.seedHex,"hex");
    assert.deepEqual(publicIdentity(createPrivateKey({key:pkcs8,format:"der",type:"pkcs8"})),
      {public_key:sample.publicKeyHex,key_id:sample.keyIdHex});
  }
});

test("concurrent init, restart, interrupted command, wrong password and file integrity", async t => {
  const dir = await mkdtemp(join(tmpdir(),"agent-key-"));
  t.after(() => rm(dir,{recursive:true,force:true}));
  assert.equal((await invoke(dir,"public")).body.error.code,"IDENTITY_NOT_FOUND");
  assert.equal((await invoke(dir,"init",password,false)).body.error.code,"UNLOCK_REQUIRED");
  const [one,two] = await Promise.all([invoke(dir,"init"), invoke(dir,"init")]);
  assert.equal(one.exit,0);
  assert.deepEqual(one,two);
  assert.equal(one.body.public_key.length,64);
  const app = join(dir,"agent-wallet"), file = join(app,"identity.json");
  assert.equal((await lstat(app)).mode & 0o777,0o700);
  assert.equal((await lstat(file)).mode & 0o777,0o600);
  const saved = await readFile(file,"utf8");
  assert.deepEqual(await invoke(dir,"public"),one);
  assert.deepEqual(await invoke(dir,"init"),one);
  assert.equal((await invoke(dir,"init","wrong-test-password")).body.error.code,"IDENTITY_UNLOCK_FAILED");

  const stalled = start(dir,"init");
  const closed = once(stalled,"close");
  stalled.kill("SIGKILL");
  await closed;
  assert.equal(await readFile(file,"utf8"),saved);
  const original = JSON.parse(saved);
  for (const [field,value] of [["N",2**25],["tag","00".repeat(16)],["public_key","11".repeat(32)],
    ["key_id","22".repeat(32)],["ciphertext","ab".repeat(48)]]) {
    const damaged = JSON.stringify({...original,[field]:value});
    await writeFile(file,damaged);
    assert.equal((await invoke(dir,"init")).exit,1,field);
    assert.equal(await readFile(file,"utf8"),damaged);
  }
  await writeFile(file,"{");
  assert.equal((await invoke(dir,"init")).body.error.code,"IDENTITY_INVALID");
  await writeFile(file,saved);
  await chmod(file,0o644);
  assert.equal((await invoke(dir,"init")).exit,1);
  await chmod(file,0o600);
  assert.deepEqual(await invoke(dir,"public"),one);
});

test("init refuses a symlink and never overwrites its target", async t => {
  const dir = await mkdtemp(join(tmpdir(),"agent-link-"));
  t.after(() => rm(dir,{recursive:true,force:true}));
  const app = join(dir,"agent-wallet"), target = join(dir,"protected");
  await mkdir(app,{mode:0o700});
  await writeFile(target,"sentinel",{mode:0o600});
  await symlink(target,join(app,"identity.json"));
  assert.equal((await invoke(dir,"init")).exit,1);
  assert.equal(await readFile(target,"utf8"),"sentinel");
});

test("interruption at exclusive publication leaves either an absent or complete identity", async t => {
  for (const afterLink of [false,true]) {
    const dir = await mkdtemp(join(tmpdir(),"agent-publish-"));
    t.after(() => rm(dir,{recursive:true,force:true}));
    // Inject a crash at the filesystem boundary in this child only.
    const preload = `import { promises as fs } from "node:fs";
      const link = fs.link.bind(fs);
      fs.link = async (...args) => {
        if (${afterLink}) await link(...args);
        process.exit(91);
      };`;
    const child = start(dir,"init",true,["--import","data:text/javascript," + encodeURIComponent(preload)]);
    const closed = once(child,"close");
    child.stdio[3].end(password + "\n");
    assert.deepEqual(await closed,[91,null]);
    const before = await invoke(dir,"public");
    if (afterLink) assert.equal(before.exit,0);
    else assert.equal(before.body.error.code,"IDENTITY_NOT_FOUND");
    const recovered = await invoke(dir,"init");
    assert.equal(recovered.exit,0);
    assert.deepEqual(await invoke(dir,"public"),recovered);
    if (afterLink) assert.deepEqual(recovered,before);
  }
});
