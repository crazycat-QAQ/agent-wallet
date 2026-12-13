import assert from "node:assert/strict";
import test from "node:test";
import { createServer } from "node:http";
import { mkdtemp, rm } from "node:fs/promises";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { Wallet, keccak256 } from "ethers";
import { broadcast, verifyRaw } from "../dist/commands/broadcast.js";
import { RequestJournal } from "../dist/state/requests.js";
import { addrBytes, word } from "../dist/commands/intent.js";
import { fields } from "../dist/protocol/wire.js";

test("an interrupted broadcast is resolved by the original hash even after the wallet locks", async t => {
  const dir=await mkdtemp(join(tmpdir(),"recover-send-"));
  const previous=process.env.XDG_DATA_HOME;
  process.env.XDG_DATA_HOME=dir;
  const hash="0x"+"ab".repeat(32), calls=[];
  let result=null;
  const server=createServer(async(req,res)=>{
    const chunks=[];
    for await (const chunk of req) chunks.push(chunk);
    const {method,params}=JSON.parse(Buffer.concat(chunks));
    calls.push([method,params]);
    res.end(JSON.stringify({jsonrpc:"2.0",id:1,result:method==="eth_chainId"?"0x2105":result}));
  });
  t.after(async()=>{
    server.close();
    if(previous===undefined) delete process.env.XDG_DATA_HOME; else process.env.XDG_DATA_HOME=previous;
    await rm(dir,{recursive:true,force:true});
  });
  await new Promise(resolve=>server.listen(0,"127.0.0.1",resolve));
  const chain={chainId:"8453",rpcUrl:new URL("http://127.0.0.1:"+server.address().port)};
  const view={state:"SIGNED",nonce_finalized:false,finalized:false,recovery_required:false,
    transaction_hash:hash,signing_attempt_id:"S9"};
  const db=await RequestJournal.open();
  const original=db.beginBroadcast(hash,"initial");
  db.close();
  const retry=async()=> (await broadcast({config:{chain}},{},"initial",view)).observation;
  const pending=await retry();
  assert.deepEqual(pending,{outcome:"UNKNOWN",report_id:original.id,transaction_hash:hash,attempt:"S9"});
  result={hash};
  const accepted=await retry();
  assert.deepEqual(accepted,{...pending,outcome:"SUBMITTED"});
  assert.deepEqual(await retry(),accepted);
  const lookup=[["eth_chainId",[]],["eth_getTransactionByHash",[hash]]];
  assert.deepEqual(calls,[...lookup,...lookup]);
});

test("signed jobs in quarantine or with a closed nonce cannot trigger payload retrieval or broadcast", async () => {
  const signed = { state: "SIGNED", nonce_finalized: false, finalized: false, recovery_required: false };
  const client = { get key() { assert.fail("unexpected request for a signed payload"); } };
  for (const flags of [
    { recovery_required: true }, { execution_status: "RECOVERY_REQUIRED" },
    { nonce_finalized: true }, { finalized: true }, { recovery_required: undefined },
  ]) {
    const view = { ...signed, ...flags, signing_attempt_id: "S9" };
    for (const label of ["initial", "retry-1"]) {
      assert.deepEqual(await broadcast(client, {}, label, view), { view });
    }
  }
});

test("a valid signature for another account, amount, chain or nonce cannot be broadcast", async () => {
  const owner = Wallet.createRandom();
  const tx = { type: 2, chainId: 8453, nonce: 9, to: "0x"+"11".repeat(20), value: 50_000_000_000_000_000n,
    maxFeePerGas: 2_000_000_000n, maxPriorityFeePerGas: 1_000_000_000n, gasLimit: 21_000n, data: "0x" };
  const plan = { chain: "8453", nonce: 9n, tx: fields(2, addrBytes(owner.address), addrBytes(tx.to), 9,
    word(tx.value), Buffer.alloc(0), tx.gasLimit, word(tx.maxFeePerGas), word(tx.maxPriorityFeePerGas), []) };
  const original = await owner.signTransaction(tx);
  const hash = keccak256(original);
  const wrong = "0x"+"00".repeat(32);
  verifyRaw(plan, original, hash, hash);
  assert.throws(() => verifyRaw(plan, original, wrong, wrong));
  assert.throws(() => verifyRaw(plan, original, hash, wrong));
  assert.throws(() => verifyRaw(plan, original, hash, undefined));
  for (const changes of [{chainId:1}, {nonce:10}, {value:0n}, {data:"0x01"}, {maxFeePerGas:3_000_000_000n}]) {
    const raw = await owner.signTransaction({...tx, ...changes});
    assert.throws(() => verifyRaw(plan, raw, keccak256(raw), keccak256(raw)));
  }
  const other = await Wallet.createRandom().signTransaction(tx);
  assert.throws(() => verifyRaw(plan, other, keccak256(other), keccak256(other)));
});
