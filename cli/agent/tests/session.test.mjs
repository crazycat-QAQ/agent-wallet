import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, readdirSync, lstatSync, rmSync,openSync,closeSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";
import { createEnvelope, unlockSigningKey } from "../dist/identity/envelope.js";
import { agentSummary } from "../dist/commands/summary.js";
const main=fileURLToPath(new URL("../dist/main.js",import.meta.url));
test("independent CLI processes reuse K1 until manual lock, without a time limit",()=>{
  const dir=mkdtempSync(join(tmpdir(),"k1-")),data=join(dir,"agent-wallet"),pw=Buffer.from("disposable fixture");
  mkdirSync(data,{mode:0o700});
  const identity=createEnvelope(pw).serialized;
  const privateSeed=Buffer.from(unlockSigningKey(identity,pw).export({format:"jwk"}).d,"base64url");
  writeFileSync(join(data,"identity.json"),identity,{mode:0o600});
  writeFileSync(join(dir,"p"),pw,{mode:0o600});
  // Advance only the test signer's clock after unlock, beyond the former maximum TTL.
  const clock=join(dir,"clock.mjs");
  writeFileSync(clock,`import { existsSync } from "node:fs";
    const now=Date.now;
    if (process.argv[2]==="serve") Date.now=()=>now()+(existsSync(new URL("./later",import.meta.url))?31*86400000:0);`);
  const env={...process.env,XDG_DATA_HOME:dir,NODE_OPTIONS:`--import="${clock}"`};
  const cli=(args,unlock=false)=>{
    const fd=openSync(join(dir,"p"),"r");
    try {return spawnSync(process.execPath,[main,...args,...(unlock?["--passphrase-fd","3"]:[]),"--json"],{env,stdio:["ignore","pipe","pipe",fd]});}
    finally {closeSync(fd);}
  };
  const entry=name=>JSON.stringify(new URL("../dist/"+name+".js",import.meta.url).href);
  const script="import {signingKey} from "+entry("commands/signed")+";import {signDomain} from "+entry("identity/session")+";const key=await signingKey(new Map());console.log(signDomain(key,'agent-wallet/agent-request/v1',Buffer.from('test')).length);";
  const sign=()=>spawnSync(process.execPath,["--input-type=module","-e",script],{env,stdio:["ignore","pipe","pipe"]});
  try {
    for (const flags of [["--ttl","3s"],["--unattended","--ttl","3d"]]) {
      assert.equal(JSON.parse(cli(["agent","unlock",...flags],true).stdout).error.code,"USAGE");
    }
    assert.equal(JSON.parse(cli(["agent","status"]).stdout).locked,true);
    const opened=cli(["agent","unlock"],true);assert.equal(opened.status,0,opened.stderr.toString());
    const state=JSON.parse(opened.stdout);
    assert.equal(state.lifetime,"until_locked_or_exit");
    assert.equal("expires_at" in state,false);
    assert.match(agentSummary("agent_unlocked",state),/until you lock it or the signer exits/);
    assert.equal(sign().stdout.toString().trim(),"64");
    writeFileSync(join(dir,"later"),"");
    const status=JSON.parse(cli(["agent","status"]).stdout);
    assert.equal(status.locked,false);
    assert.equal(status.key_id,state.key_id);
    assert.equal(status.lifetime,state.lifetime);
    assert.equal("expires_at" in status,false);
    assert.equal(sign().stdout.toString().trim(),"64");
    assert.equal(cli(["agent","lock"]).status,0);
    assert.equal(JSON.parse(cli(["agent","status"]).stdout).locked,true);
    assert.match(sign().stderr.toString(),/UNLOCK_REQUIRED/);
    assert.equal(JSON.parse(cli(["agent","unlock"],true).stdout).key_id,state.key_id);
    const outputs=[opened.stdout,opened.stderr];
    for(const file of readdirSync(data)) {
      const path=join(data,file);
      if(lstatSync(path).isFile()) outputs.push(readFileSync(path));
    }
    for(const output of outputs) for(const secret of [pw,privateSeed,privateSeed.toString("hex"),privateSeed.toString("base64url")])
      assert.equal(output.includes(secret),false);
  } finally {cli(["agent","lock"]);rmSync(dir,{recursive:true,force:true});}
});
