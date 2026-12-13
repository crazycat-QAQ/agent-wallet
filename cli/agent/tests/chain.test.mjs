import assert from "node:assert/strict";
import { test } from "node:test";
import { mkdtemp, mkdir, writeFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createServer } from "node:http";
import { createServer as tcpServer } from "node:net";
import { balance } from "../dist/commands/chain.js";
import { chainEvidence } from "../dist/commands/observation.js";
import { requestJson } from "../dist/walletd/status.js";

test("a stale receipt or a mismatch at its transaction position cannot prove execution", async () => {
  const hash="0x"+"11".repeat(32), blockHash="0x"+"22".repeat(32);
  const receipt={transactionHash:hash,blockHash,blockNumber:"0xc",transactionIndex:"0x0",status:"0x1"};
  const block={hash:blockHash,number:"0xc",transactions:[hash]};
  const server=createServer(async(req,res)=>{
    const chunks=[];
    for await (const chunk of req) chunks.push(chunk);
    const {method,params}=JSON.parse(Buffer.concat(chunks));
    const result=method==="eth_chainId"?"0x1":method==="eth_getTransactionReceipt"?receipt:
      params[0]==="0xc"?block:{number:"0x10"};
    res.end(JSON.stringify({jsonrpc:"2.0",id:1,result}));
  });
  try {
    await new Promise(resolve=>server.listen(0,"127.0.0.1",resolve));
    const chain={chainId:"1",rpcUrl:new URL("http://127.0.0.1:"+server.address().port)};
    const state=async()=> (await chainEvidence(chain,hash)).state;
    assert.equal(await state(),"EXECUTION_SUCCEEDED");
    receipt.status="0x0";
    assert.equal(await state(),"EXECUTION_FAILED");
    receipt.status="0x1";
    block.hash="0x"+"33".repeat(32);
    assert.equal(await state(),"UNVERIFIED");
    block.hash=blockHash;
    block.transactions.unshift("0x"+"44".repeat(32));
    assert.equal(await state(),"UNVERIFIED");
    receipt.transactionIndex="0x1";
    assert.equal(await state(),"EXECUTION_SUCCEEDED");
  } finally {
    server.close();
  }
});

test("RPC diagnostics distinguish lookup failure from a non-TLS endpoint", async () => {
  const lookup = (_host, _options, done) => done(Object.assign(new Error("lookup"), {code:"ENOTFOUND"}));
  await assert.rejects(requestJson({protocol:"https:", hostname:"fixture.invalid", lookup}, "RPC_UNAVAILABLE"),
    {message:"RPC_DNS_FAILED"});
  const server = tcpServer(socket => socket.once("data", () => socket.end("HTTP/1.0 400 Bad Request\r\n\r\n")));
  try {
    await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
    await assert.rejects(requestJson({protocol:"https:", hostname:"127.0.0.1", port:server.address().port}, "RPC_UNAVAILABLE"),
      {message:"RPC_TLS_FAILED"});
  } finally {
    server.close();
  }
});

test("balance pins native and token reads to the same canonical block and preserves uint256", async () => {
  const dir = await mkdtemp(join(tmpdir(),"balance-"));
  const saved = process.env.XDG_CONFIG_HOME;
  process.env.XDG_CONFIG_HOME = dir;
  const hash = "0x"+"aa".repeat(32), account = "0x"+"11".repeat(20);
  const server = createServer(async (req,res) => {
    const chunks = [];
    for await (const part of req) chunks.push(part);
    const {method,params} = JSON.parse(Buffer.concat(chunks));
    let result;
    if (method === "eth_chainId") result = "0x1";
    else if (method === "eth_getBlockByNumber") result = {hash,number:"0xf"};
    else {
      assert.deepEqual(params[1],{blockHash:hash,requireCanonical:true});
      if (method === "eth_call") assert.equal(params[0].data,"0x70a08231"+account.slice(2).padStart(64,"0"));
      result = "0x"+"f".repeat(64);
    }
    res.end(JSON.stringify({jsonrpc:"2.0",id:1,result}));
  });
  try {
    await new Promise(resolve=>server.listen(0,"127.0.0.1",resolve));
    const cfg = join(dir,"agent-wallet");
    await mkdir(cfg,{mode:0o700});
    await writeFile(join(cfg,"config.json"),JSON.stringify({version:1,agentSocket:"/tmp/agent.sock",defaults:{chain:"eth"},
      chains:{eth:{chainId:"1",rpcUrl:"http://127.0.0.1:"+server.address().port}}}),{mode:0o600});
    for (const extra of [[],["--token",account]]) {
      const view = await balance(["--address",account,...extra]);
      assert.equal(view.balance,((1n<<256n)-1n).toString());
      assert.equal(view.block_hash,hash);
    }
  } finally {
    server.close();
    if (saved === undefined) delete process.env.XDG_CONFIG_HOME; else process.env.XDG_CONFIG_HOME=saved;
    await rm(dir,{recursive:true,force:true});
  }
});
