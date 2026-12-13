import test from "node:test";
import assert from "node:assert/strict";
import { limits, grantBody } from "../dist/protocol/cancel-grant.js";
import { map } from "../dist/protocol/binding.js";

test("a per-request cancellation carries the reviewed R9 and separately bounded gas authority", () => {
  const input = {
    "max-fee-per-gas-wei": "5000000000",
    "max-priority-fee-per-gas-wei": "2000000000",
    "gas-budget-wei": "200000000000000",
    seconds: "180",
  };
  const caps = limits(input);
  assert.equal(caps.max_variants, 1);
  for (const changed of [
    { seconds: "1801" },
    { "max-variants": "17" },
    { "gas-budget-wei": "0" },
    { "max-priority-fee-per-gas-wei": "5000000001" },
  ]) {
    assert.throws(() => limits({ ...input, ...changed }), /INVALID_GRANT_LIMIT/);
  }
  const plan = {
    wallet_id: "W1",
    request_id: "R9",
    plan_hash: "0x" + "ab".repeat(32),
    nonce_generation: 2,
    agent_id: "agent-1",
    credential_version: 3,
    binding_version: 4,
    key_id: "cd".repeat(32),
    decimals: 18,
    unit_version: "1",
    fee_contract: "additive-rollup/estimate/v1",
  };
  const body = map(
    grantBody({ pin: { environment: "test", instance_id: "A" } }, "G1", plan, caps, 123456789),
  );
  assert.deepEqual([...body.get(3).values()], ["test", "A", "W1", "R9"]);
  assert.equal(body.get(5).toString("hex"), plan.plan_hash.slice(2));
  assert.equal(body.get(6), 2);
  assert.equal(body.get(7), "CANCEL");
  assert.equal(body.get(8).get(1), 21000);
  assert.equal(BigInt("0x" + body.get(9).toString("hex")), 200000000000000n);
  assert.deepEqual([...body.get(12).values()], ["agent-1", 3, 4, Buffer.from(plan.key_id, "hex")]);
  assert.equal(body.get(13), 123456789);
  assert.equal(body.get(14), plan.fee_contract);
});

import { createServer } from "node:http";
import { generateKeyPairSync } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { keyId, publicKey, Vault } from "../dist/state/vault.js";
import { cancelGrant } from "../dist/wallets/cancel-grant.js";
import { encode, fields, hash, signCommand, zero } from "../dist/protocol/wire.js";
import { inspect } from "../dist/protocol/binding.js";
import { reviewPlan } from "../dist/protocol/cancel-grant.js";

test("grant review, issuance and status sign with today's Owner after rotation", async t => {
  const dir = mkdtempSync(join(tmpdir(),"aw-grant-")), path = join(dir,"s");
  const file = join(dir,"owner.sqlite"), pass=Buffer.from("test rotation passphrase");
  const mask=process.umask(0o077);
  let v;
  try { v=new Vault(pass,true,file); } finally { process.umask(mask); }
  const original=keyId(publicKey(v.identity)), now=Date.now();
  const pin={environment:"test",role:"local",instance_id:"A"};
  const registration=Buffer.from(JSON.stringify({pin,endpoint:"unix://"+path}));
  const agentPub=publicKey(generateKeyPairSync("ed25519").privateKey);
  const agent=fields("K1",agentPub,keyId(agentPub),1,1,"ACTIVE",["transaction.nonce-repair.prepare","transaction.confirm"]);
  const chain=fields("eip155","8453","evm/eip1559/v1",1,true,[],[],[],[],fields(18,1));
  const manifest=fields("agent-wallet/policy-manifest/v1",1,"test","A","W1","key",1,zero,"ed25519",1,original,
    agent,now-1000,now+86400000,zero,fields(1,"utc_day",1,true,fields(1,1),[chain]));
  const binding={local:"A",wallet:"W1",operation:"install",manifest:encode(manifest).toString("base64")};
  const planDomain="walletd/evm-transaction-plan/v1";
  const raw=encode(fields(planDomain,1,1,fields("eip155","8453","evm/eip1559/v1",1,"A","W1",1,"key"),"TRANSFER",1,
    fields(2,Buffer.alloc(20,1),Buffer.alloc(20,2),9,zero,Buffer.alloc(0),21000,zero,zero),fields("NATIVE")));
  const planHash="0x"+hash(planDomain+"\0",raw).toString("hex");
  const reply={wallet_id:"W1",plan:raw.toString("base64"),source_can_cancel:true,
    source_agent:{agent_id:"K1",key_id:keyId(agentPub).toString("hex"),credential_version:1,binding_version:1},
    transaction:{request_id:"R9",nonce:9,nonce_generation:1,nonce_finalized:false,recovery_required:false,quota_state:"EXPOSURE_LOCKED",plan_hash:planHash}};
  const observed=[];
  let grant;
  const server=createServer(async(req,res)=>{
    const chunks=[];
    for await (const chunk of req) chunks.push(chunk);
    const post=req.method==="POST";
    const packet=post?JSON.parse(Buffer.concat(chunks).toString()):{proof:req.headers["x-wallet-proof"],body:req.headers["x-wallet-body"]};
    const header=map(Buffer.from(packet.proof,"base64")).get(1).get(1);
    observed.push([header.get(6),header.get(7)]);
    const body=map(Buffer.from(packet.body,"base64"));
    if(post)grant={grant_id:"G1",grant_hash:[...header.get(9)],state:"REGISTERED",used_variants:0,max_variants:1,expires_at_ms:body.get(13)};
    res.end(JSON.stringify(post?grant:body.has(13)?{wallet_id:"W1",grant}:reply));
  });
  t.after(async()=>{
    v.close();
    await new Promise(resolve=>server.close(resolve));
    rmSync(dir,{recursive:true,force:true});
  });
  await new Promise((resolve,reject)=>server.once("error",reject).listen(path,resolve));
  v.set("head/test/A",{sequence:3,hash:zero.toString("hex")});
  v.set("registration/A",hash("",registration).toString("hex"));
  v.set("registration-current/A",registration.toString("base64"));
  v.set("binding/APP1",binding);
  v.set("binding-command/test/A/install",{receipt:{phase:"COMMITTED"}});
  v.set("rotation/result/rot",{operation:"rot",state:"COMPLETE",nodes:[{alias:"A",state:"VERIFIED",owner_version:"2"}]});
  v.set("rotation/request/rot/A",signCommand(v.identity,{env:"test",instance:"A",operation:"rot",type:"owner.rotate.v1",
    issued:now,expires:now+60000,sequence:2,previous:zero,digest:zero}));
  v.installIdentity(generateKeyPairSync("ed25519").privateKey,{"test/A":"2"});
  v.close();
  v=new Vault(pass,false,file);
  assert.throws(()=>inspect(v,binding,{pin}),/BINDING_SCOPE_MISMATCH/);
  const review=await cancelGrant(v,"inspect","G1",{local:"A",wallet:"W1",request:"R9",binding:"APP1",json:true});
  assert.equal(review.owner_version,"2");
  assert.equal(review.plan_hash,planHash);
  const approve={"plan-hash":planHash,"max-fee-per-gas-wei":"5000000000","max-priority-fee-per-gas-wei":"2000000000",
    "gas-budget-wei":"200000000000000",seconds:"180",json:true};
  const issued=await cancelGrant(v,"cancel","G1",approve);
  assert.equal(issued.state,"REGISTERED");
  assert.deepEqual(await cancelGrant(v,"status","G1",{json:true}),issued);
  assert.deepEqual(observed,Array(5).fill([keyId(publicKey(v.identity)),2]));
  manifest.set(11,zero);
  const bad={...binding,manifest:encode(manifest).toString("base64")};
  assert.throws(()=>reviewPlan(v,{pin},bad,"R9",reply),/BINDING_SCOPE_MISMATCH/);

  manifest.set(4,"A0");
  manifest.set(11,original);
  const recovered={...binding,operation:"replacement",manifest:encode(manifest).toString("base64"),
    recovery:{id:"REC1",source:"A0",target:"A",keyRef:"key"}};
  v.set("binding/APP2",recovered);
  const recoveredReview=()=>cancelGrant(v,"inspect","G2",{local:"A",wallet:"W1",request:"R9",binding:"APP2"});
  v.set("recovery-enrollment/REC1/candidate",{application:"APP2",manifest:recovered.manifest});
  v.set("recovery-enrollment/REC1/authority","policy receipt");
  await assert.rejects(recoveredReview(),/BINDING_INSTALLATION_REQUIRED/);
  v.set("recovery-enrollment/REC1/local","local receipt");
  assert.equal((await recoveredReview()).plan_hash,planHash);
});
