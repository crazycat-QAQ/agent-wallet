import assert from "node:assert/strict";
import { createPrivateKey, randomUUID } from "node:crypto";
import { dropDeriveReply, resumeUnsent } from "./agent_derive_retry.mjs";
import { proveBinding } from "../../agent/dist/protocol/binding.js";
import { signRequest, digest } from "../../agent/dist/protocol/wire.js";
import { signedCall, sendPacket, signedPacket, businessBody } from "../../agent/dist/walletd/signed.js";

const [environment,instance,wallet,socket,action,...args] = process.argv.slice(2);
const scope = {environment,instance,wallet,agent:"management-agent",credential:1n};
const key = createPrivateKey({key:Buffer.concat([Buffer.from("302e020100300506032b657004220420","hex"),Buffer.alloc(32,44)]),format:"der",type:"pkcs8"});
if (action === "discovery-cli") {
  // Install the fixture's public-test identity using the real envelope format.
  const crypto = (await import("node:crypto")).default;
  const { mock } = await import("node:test");
  const { syncBuiltinESMExports } = await import("node:module");
  const { mkdirSync, writeFileSync, openSync, closeSync } = await import("node:fs");
  const { join } = await import("node:path");
  const { spawnSync } = await import("node:child_process");
  const gen = mock.method(crypto, "generateKeyPairSync", () => ({privateKey:key}));
  syncBuiltinESMExports();
  const { createEnvelope } = await import("../../agent/dist/identity/envelope.js");
  const pass = Buffer.from("fixture-wallet-password");
  const envelope = createEnvelope(pass);
  gen.mock.restore();
  syncBuiltinESMExports();
  const root=process.env.XDG_DATA_HOME, dir=join(root,"agent-wallet");
  mkdirSync(dir,{recursive:true,mode:0o700});
  writeFileSync(join(dir,"identity.json"),envelope.serialized,{mode:0o600});
  writeFileSync(join(dir,"config.json"),JSON.stringify({version:1,agentSocket:socket,defaults:{chain:"test"},chains:{test:{chainId:"1",rpcUrl:"http://localhost"}}}),{mode:0o600});
  writeFileSync(join(dir,"test-pass"),pass,{mode:0o600});
  for(const cmd of ["list","show"]){
    const fd=openSync(join(dir,"test-pass"),"r");
    const proc=spawnSync(process.execPath,["../../../../cli/agent/dist/main.js","wallet",cmd,"--passphrase-fd","3","--json"],{stdio:["ignore","pipe","pipe",fd],env:{...process.env,XDG_CONFIG_HOME:root}});
    closeSync(fd);
    assert.equal(proc.status,0,proc.stdout.toString()+proc.stderr.toString());
    const result=JSON.parse(proc.stdout);
    assert.equal((cmd==="list"?result.wallets[0]:result.wallet).wallet_id,wallet);
  }
} else if (action === "prove") {
  process.stdout.write(proveBinding(key,Buffer.from(args[0],"base64"),scope,Number(args[1]),Number(args[2])));
} else if (action === "derive-drop") {
  process.stdout.write(JSON.stringify(await dropDeriveReply(key,scope,socket)));
} else if (action === "derive-unsent") {
  process.stdout.write(JSON.stringify(await resumeUnsent(key,scope,socket)));
} else if (action === "derive-revoked") {
  await assert.rejects(signedCall(key,scope,socket,"derive-first",{kind:"address.derive",chain:"1"},true),
    e => ["AUTHENTICATION_FAILED","AUTHORIZATION_DENIED"].includes(e.walletdCode));
} else if (action === "rejections") {
  const issued = Date.now(), call = {kind:"wallet.read"};
  const replay = {session:randomUUID(),request:randomUUID(),idempotency:randomUUID(),message:randomUUID(),sequence:1n,issued,expires:issued+60000};
  const packet = signedPacket(key,scope,replay,call);
  await sendPacket(socket,packet);
  const denied = async p => assert.rejects(sendPacket(socket,p), e => e.message === "NODE_REJECTED");
  await denied(signedPacket(key,{...scope,wallet:"another"},replay,call));
  await denied(signedPacket(key,{...scope,credential:2n},replay,call));
  await denied({...packet,body:businessBody(scope,"changed-body",call).body});
  const hash = digest("agent-wallet/local-management-body/v1\0",packet.body);
  await denied({...packet,proof:signRequest(key,scope,"address.derive.v1",hash,replay)});
  await denied(signedPacket(key,scope,{...replay,session:randomUUID(),message:randomUUID(),request:randomUUID(),sequence:4n},call));
  await denied(signedPacket(key,scope,{...replay,issued:issued-1000},call));
  await denied(signedPacket(key,scope,{...replay,request:randomUUID(),message:randomUUID(),sequence:2n},call));
} else {
  const derive = action.startsWith("derive");
  const call = derive ? {kind:"address.derive",chain:"1"} : {kind:"wallet.read"};
  const result = await signedCall(key,scope,socket,derive?"derive-first":"read-first",call,action.includes("resume"));
  assert.equal(result.wallet_id,wallet);
  process.stdout.write(JSON.stringify(result));
}
