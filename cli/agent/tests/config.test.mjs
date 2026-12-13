import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, mkdir, writeFile, chmod, rm } from "node:fs/promises";
import http from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { once } from "node:events";
import { readConfig, verifySelection } from "../dist/state/config.js";
import { nodeStatus, checkRpc } from "../dist/walletd/status.js";

test("two configured chains, actual HTTP and Unix socket, and wallet guards", async t => {
  const dir = await mkdtemp(join(tmpdir(), "ac-"));
  t.after(() => rm(dir, {recursive:true, force:true}));
  process.env.XDG_CONFIG_HOME = dir;
  t.after(() => delete process.env.XDG_CONFIG_HOME);
  const app = join(dir,"agent-wallet");
  await mkdir(app,{mode:0o700});
  const socket = join(dir,"a.sock");
  const status = {api_version:1,node_role:"local",state:"SEALED",identity_ready:false,development_mode:true};
  const a = http.createServer((req,res) => {
    assert.equal(req.url,"/v1/status");
    res.end(JSON.stringify({...status, other:"hidden"}));
  });
  a.listen(socket);
  await once(a,"listening");
  t.after(() => a.close());
  const rpc = http.createServer(async (req,res) => {
    let raw = "";
    for await (const chunk of req) raw += chunk;
    assert.equal(JSON.parse(raw).method,"eth_chainId");
    res.end(JSON.stringify({jsonrpc:"2.0",id:1,result:"0x2105"}));
  });
  rpc.listen(0,"127.0.0.1");
  await once(rpc,"listening");
  t.after(() => rpc.close());
  const rpcUrl = "http://127.0.0.1:" + rpc.address().port;
  const config = {version:1,agentSocket:socket,chains:{base:{chainId:"8453",rpcUrl},other:{chainId:"1",rpcUrl}},defaults:{chain:"base"}};
  const file = join(app,"config.json");
  await writeFile(file, JSON.stringify(config),{mode:0o600});
  const selected = await readConfig();
  assert.deepEqual(await nodeStatus(selected.socket),status);
  await checkRpc(selected.chain);
  await assert.rejects(checkRpc((await readConfig("other")).chain),/MISMATCH/);
  await assert.rejects(readConfig("missing"),/UNKNOWN_CHAIN/);
  await assert.rejects(nodeStatus(join(dir,"missing")),/NODE_UNAVAILABLE/);
  if (process.getuid() !== 0) {
    await chmod(socket,0);
    await assert.rejects(nodeStatus(socket),/NODE_UNAVAILABLE/);
  }
  await chmod(file,0o644);
  await assert.rejects(readConfig(),/CONFIG_FILE/);
  assert.throws(() => verifySelection("W1","W2"),/WALLET_MISMATCH/);
  assert.throws(() => verifySelection("W1","W1",{walletId:"W2",id:"x"},"x"),/ADDRESS_MISMATCH/);
});
