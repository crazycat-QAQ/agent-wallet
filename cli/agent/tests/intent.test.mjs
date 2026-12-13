import { test } from "node:test";
import assert from "node:assert/strict";
import { terms, units } from "../dist/commands/terms.js";
import { decode } from "../dist/protocol/wire.js";
import { address } from "../dist/commands/chain.js";
import { addrBytes } from "../dist/commands/intent.js";

test("reads, token selection and payment intents validate mixed-case addresses before normalization", () => {
  const valid="0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359";
  for(const input of [valid,valid.toLowerCase(),"0x"+valid.slice(2).toUpperCase()]) {
    assert.equal(address(input), valid.toLowerCase());
    assert.equal(addrBytes(input).toString("hex"), valid.slice(2).toLowerCase());
  }
  for(const input of [valid.replace("fB","fb"),valid.slice(2),valid.slice(0,-1)]) {
    assert.throws(()=>address(input),/INVALID_ADDRESS/);
    assert.throws(()=>addrBytes(input),/INVALID_ADDRESS/);
  }
});
test("decimal input respects the approved precision and uint256 ceiling",()=>{
  assert.equal(units("0.05",18),50000000000000000n);
  assert.equal(units("1.234567",6),1234567n);
  for(const bad of ["1e1","0.1234567","-1","01","1."]) assert.throws(()=>units(bad,6));
  assert.equal(units(String((1n<<256n)-1n),0),(1n<<256n)-1n);
  assert.throws(()=>units(String(1n<<256n),0));
});

test("one token input supplies both the selected policy asset and the intent bytes", async t => {
  const input = "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359", unit = {decimals:6, version:"1"};
  const tokens = Array.from({length:63},(_,i)=>({contract:"0x"+i.toString(16).padStart(40,"0"), unit}));
  tokens.push({contract:input.toLowerCase(),unit});
  const chain = {chain_id:"1",profile_id:"evm/eip1559/v1",rules_version:1,native_unit:unit,tokens};
  const client = {config:{chain:{chainId:"1",defaultAddressId:"D1"}},scope:{instance:"A",wallet:"W1"},
    wallet:{chains:[chain],addresses:[{address_id:"D1",address:"0x"+"11".repeat(20)}]}};
  const opts = new Map([["--token",input],["--to","0x"+"22".repeat(20)],["--amount","0.5"]]);
  const getter = t.mock.method(opts,"get");
  const {tx, body} = await terms(client,"erc20",opts);
  assert.equal(getter.mock.calls.filter(c=>c.arguments[0]==="--token").length,1);
  assert.equal(tx.to,input.toLowerCase());
  assert.equal(decode(body,4096).get(8).toString("hex"),input.slice(2).toLowerCase());
  opts.set("--token",input.replace("fB","fb"));
  await assert.rejects(terms(client,"erc20",opts),/INVALID_ADDRESS/);
});
