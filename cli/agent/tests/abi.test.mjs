import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, mkdir, writeFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { calldata, importABI } from "../dist/commands/intent.js";

test("ABI lookup is scoped to chain and contract and resolves a full overload signature", async t => {
  const dir = await mkdtemp(join(tmpdir(),"abi-"));
  t.after(() => rm(dir,{recursive:true,force:true}));
  const saved = [process.env.XDG_CONFIG_HOME, process.env.XDG_DATA_HOME];
  t.after(() => ["XDG_CONFIG_HOME","XDG_DATA_HOME"].forEach((k,i) => {
    if (saved[i] === undefined) delete process.env[k]; else process.env[k] = saved[i];
  }));
  process.env.XDG_CONFIG_HOME = dir;
  process.env.XDG_DATA_HOME = dir;
  const app = join(dir,"agent-wallet");
  await mkdir(app,{mode:0o700});
  await writeFile(join(app,"config.json"), JSON.stringify({version:1,agentSocket:"/tmp/example.sock",
    defaults:{chain:"base"},chains:{base:{chainId:"8453",rpcUrl:"http://localhost"}}}),{mode:0o600});
  const contract = "0x"+"55".repeat(20), to = "0x"+"11".repeat(20), file = join(dir,"abi.json");
  await writeFile(file, JSON.stringify({abi:["function transfer(address,uint256)","function transfer(bytes)"]}));
  await importABI(["--contract",contract,"--file",file]);
  const params = new Map([["--function","transfer(address,uint256)"],["--args",JSON.stringify([to,"100000"])]]);
  const expected = "0xa9059cbb"+to.slice(2).padStart(64,"0")+"186a0".padStart(64,"0");
  const encoded = await calldata("8453",contract,params);
  assert.deepEqual(encoded, await calldata("8453",contract,new Map([["--calldata",expected]])));
  await assert.rejects(calldata("1",contract,params));
  await assert.rejects(calldata("8453",to,params));
  await assert.rejects(calldata("8453",contract,new Map([["--function","transfer"]])));
  const raw = value => calldata("8453",contract,new Map([["--calldata",value]]));
  assert.equal((await raw("0x")).length,0);
  assert.equal((await raw("0x"+"ab".repeat(65536))).length,65536);
  await assert.rejects(raw("0x"+"ab".repeat(65537)));
  await assert.rejects(raw("0xf"));
});
