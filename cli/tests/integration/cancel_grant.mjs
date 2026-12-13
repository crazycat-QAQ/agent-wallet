// Wire-level negative probes that the product Owner CLI deliberately cannot construct.
import https from "node:https";
import http from "node:http";
import { randomUUID } from "node:crypto";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { Vault, keyId } from "../../owner/dist/state/vault.js";
import { fields, encode, hash, signCommand } from "../../owner/dist/protocol/wire.js";
import { readNode } from "../../owner/dist/nodes/registry.js";
import { reserve, acknowledge } from "../../owner/dist/nodes/sequence.js";
import { post } from "../../owner/dist/nodes/transport.js";

const [fd, socket, wallet, job, planHash, generation, agent, publicKey, credential, binding] = process.argv.slice(2);
const pass = readFileSync(Number(fd)), vault = new Vault(pass, false);
pass.fill(0);
async function exercise() {
  const node = readNode(vault, "A");
  const path = "/v1/admin/transactions/"+job;
  async function read(target, raw, proof, route = path) {
    const url = new URL(target.endpoint), local = url.protocol === "unix:";
    return new Promise((resolve,reject) => {
      const req = (local ? http : https).get({
        ...(local ? {socketPath:url.pathname} : {hostname:url.hostname, port:url.port, ca:target.ca, minVersion:"TLSv1.3"}),
        path:route, headers:{"X-Wallet-Body":raw.toString("base64"), "X-Wallet-Proof":proof}, agent:false,
      }, res => {
        const chunks=[];
        res.on("data", b=>chunks.push(b));
        res.on("end", ()=>resolve({status:res.statusCode, ...JSON.parse(Buffer.concat(chunks))}));
      });
      req.on("error", reject);
    });
  }
  const queryDomain = "agent-wallet/transaction-query-body/v1";
  function query(id, selector) {
    const b = fields(queryDomain,1,"transaction.owner.read","test","A",wallet,job,id,0,"",0,0);
    if (selector) { b.set(13, selector.id); b.set(14, selector.hash); }
    return encode(b);
  }
  async function lookup(target, selector) {
    const id = randomUUID(), raw=query(id,selector), t=Date.now();
    const signed = signCommand(vault.identity,{env:"test",instance:"A",wallet,operation:id,type:"transaction.owner.read.v1",
      digest:hash(queryDomain+"\0",raw),issued:t,expires:t+30000,sequence:1,previous:Buffer.alloc(32)});
    return read(target,raw,signed.proof);
  }
  const op = randomUUID(), queryBody = query(op);
  const expectedAgent = {agent_id:agent, key_id:keyId(Buffer.from(publicKey,"hex")).toString("hex"),
    credential_version:Number(credential), binding_version:Number(binding)};
  const lookupPlan = reserve(vault,"test/A",op,(sequence,previous)=>({
    body:queryBody.toString("base64"),...signCommand(vault.identity,{env:"test",instance:"A",wallet,operation:op,type:"transaction.owner.read.v1",
    digest:hash(queryDomain+"\0",queryBody),issued:Date.now(),expires:Date.now()+60000,sequence,previous:Buffer.from(previous,"hex")})
  }));
  const plan = await read(node, queryBody, lookupPlan.proof);
  assert.equal(plan.status,200,JSON.stringify(plan.error));
  assert.deepEqual(plan.source_agent,expectedAgent);
  assert.equal(plan.transaction.request_id,job);
  assert.equal(plan.wallet_id,wallet);
  assert.equal(hash("walletd/evm-transaction-plan/v1\0",Buffer.from(plan.plan,"base64")).toString("hex"),planHash);
  assert.equal((await read(node,queryBody,lookupPlan.proof,path+"-wrong")).status >= 400,true);
  assert.equal((await read({...node,endpoint:"unix://"+socket.replace("admin.sock","agent.sock")},queryBody,lookupPlan.proof)).status,404);
  const damaged = Buffer.from(lookupPlan.proof,"base64");
  damaged[damaged.length-1] ^= 1;
  assert.ok((await read(node,queryBody,damaged.toString("base64"))).status >= 400);
  acknowledge(vault,"test/A",lookupPlan,()=>{});
  const domain = "agent-wallet/nonce-repair-grant/v1", grantPath=path+":repair-grant";
  const word = n => Buffer.from(n.toString(16).padStart(64, "0"), "hex");
  function terms(id, expires) {
    return fields(domain,1,fields("test","A",wallet,job),id,Buffer.from(planHash,"hex"),BigInt(generation),"CANCEL",
      fields(21000,word(5000000000n),word(2000000000n)),word(200000000000000n),1,fields(18,1),
      fields(agent,BigInt(credential),BigInt(binding),keyId(Buffer.from(publicKey,"hex"))),expires,"additive-rollup/estimate/v1");
  }
  function packetFor(terms, sequence, previous, issued, expires) {
    const raw = encode(terms);
    return {body:raw.toString("base64"),...signCommand(vault.identity,{env:"test",instance:"A",wallet,
      operation:terms.get(4),type:"transaction.nonce-repair.grant.v1",digest:hash(domain+"\0",raw),
      issued,expires,sequence,previous:Buffer.from(previous,"hex")})};
  }
  const head=vault.get("head/test/A");
  for (const [k,v] of [[7,"FILL"],[12,null],[5,Buffer.alloc(32,1)],[6,999]]) {
    const now=Date.now(), t=terms(randomUUID(),now+60000); t.set(k,v);
    const {body,proof}=packetFor(t,head.sequence+1,head.hash,now,now+60000);
    await assert.rejects(post(node,grantPath,{body,proof}),/AUTHORIZATION_DENIED|SCOPE_MISMATCH/);
  }
  async function register(id,ttl) {
    const now=Date.now(), t=terms(id,now+ttl);
    const pending=reserve(vault,"test/A",id,(sequence,previous)=>packetFor(t,sequence,previous,now,now+3500));
    const packet={body:pending.body,proof:pending.proof};
    const receipt=await post(node,grantPath,packet);
    assert.deepEqual(await post(node,grantPath,packet),receipt);
    const digest=hash(domain+"\0",encode(t));
    assert.equal(receipt.grant_id,id);
    assert.equal(Buffer.from(receipt.grant_hash).toString("hex"),digest.toString("hex"));
    return {id,digest,pending,receipt,packet,now};
  }
  const short = await register("G-short",3000);
  acknowledge(vault,"test/A",short.pending,()=>{});
  const {id,digest,pending,receipt,packet,now} = await register("G-protocol",120000);
  await new Promise(resolve=>setTimeout(resolve,Math.max(0,now+3600-Date.now())));
  await assert.rejects(post(node,grantPath,packet), /AUTHENTICATION_EXPIRED/);
  assert.equal((await lookup(node,{id:short.id,hash:short.digest})).grant.state,"EXPIRED");
  const reference = {id,hash:digest};
  const found = await lookup(node,reference);
  assert.equal(found.status,200,JSON.stringify(found.error));
  assert.equal(found.grant.state,"REGISTERED");
  assert.deepEqual(found.grant.grant_hash,receipt.grant_hash);
  assert.equal(found.grant.used_variants,0);
  assert.ok((await lookup(node,{id,hash:Buffer.alloc(32,1)})).status >= 400);
  if (process.env.TEST_POLICY_HTTPS) {
    const policy = readNode(vault,"B");
    assert.equal((await lookup(policy,reference)).status,404);
    await assert.rejects(post(policy,grantPath,packet), /NOT_FOUND/);
  }
  acknowledge(vault, "test/A", pending, () => {});
  console.log(JSON.stringify({ id, hash:digest.toString("hex") }));
}
try { await exercise(); } finally { vault.close(); }
