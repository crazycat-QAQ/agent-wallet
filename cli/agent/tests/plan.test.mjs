import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { decode,encode,fields } from "../dist/protocol/wire.js";
import { verifyPlan,confirmDomain } from "../dist/protocol/plan.js";
import { intentBody,word } from "../dist/commands/intent.js";
const base = new URL("../../../walletd/internal/adapters/canonicalcbor/testdata/",import.meta.url);
const vectors = path=>JSON.parse(readFileSync(new URL(path+"/vectors.json",base),"utf8"));
test("canonical intents match all walletd vectors",()=>{
  for(const v of vectors("evm-intent-v1")) {
    const bytes=x=>x===null?null:Buffer.from(x,"hex");
    const kind=v.token!==null?"erc20":v.data!==null?"contract":"native";
    const body=intentBody(kind,fields("eip155","1","evm/eip1559/v1",1,"instance","wallet","address"),
      fields(BigInt(v.gas),word(BigInt(v.fee)),word(BigInt(v.tip))),bytes(v.to),BigInt(v.amount),bytes(v.token),bytes(v.data),"");
    assert.equal(body.toString("hex"),v.encoded);
  }
});
test("plan review checks recipient, fees, nonce commitment and optional top-level digest",()=>{
  const v=vectors("evm-plan-v1").vectors[0], raw=Buffer.from(v.cborHex,"hex");
  const p=decode(raw,96000), b=p.get(4), tx=p.get(7);
  const intent=intentBody("native",fields(...[1,2,3,4,5,6,7].map(k=>b.get(k))),fields(tx.get(7),tx.get(8),tx.get(9)),
    tx.get(3),BigInt(v.input.amount),null,null,"");
  const c=fields(confirmDomain,"test",b.get(5),b.get(6),"R9",raw,1,2,null);
  const reply={request_id:"R9",plan:raw.toString("base64"),confirmation_body:encode(c).toString("base64")};
  const check=r=>verifyPlan(r,intent,v.input.from,"local_hd","test");
  assert.equal(check(reply).nonce,0n);
  assert.equal(check({...reply,plan_hash:check(reply).hash}).job,"R9");
  assert.throws(()=>check({...reply,plan_hash:"0".repeat(64)}));
  const historical=new Map(p);
  historical.set(11,fields(1,"0x"+"12".repeat(32),1,"ETH",word(1n),word(0n),word(0n),18));
  const quoted=encode(historical), committed=new Map(c);
  committed.set(6,quoted);
  assert.equal(check({...reply,plan:quoted.toString("base64"),confirmation_body:encode(committed).toString("base64")}).quote.execution_fee,String(tx.get(7)));
  const reviewedReply = {...reply, plan:quoted.toString("base64"), confirmation_body:encode(committed).toString("base64")};
  const input = decode(intent, 72000);
  const review = () => verifyPlan(reviewedReply, encode(input), v.input.from, "local_hd", "test");
  input.set(2, 2);
  assert.equal(review().job, "R9");
  input.set(5, null);
  assert.equal(review().job, "R9");
  assert.throws(() => verifyPlan(reply, encode(input), v.input.from, "local_hd", "test"));
  input.set(5, fields(BigInt(tx.get(7)) + 1n, tx.get(8), tx.get(9)));
  assert.throws(review);
  input.set(2, 1);
  assert.equal(review().job, "R9");
  for(const [key,value] of [[3,Buffer.alloc(20)],[5,word(99n)],[6,Buffer.from([1])],[4,9],[8,word(99_000_000_000n)]]) {
    const original=tx.get(key);tx.set(key,value);
    assert.throws(()=>check({...reply,plan:encode(p).toString("base64")}));
    tx.set(key,original);
  }
});
