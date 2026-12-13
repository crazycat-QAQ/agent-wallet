import test from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { mkdtempSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { Vault } from "../dist/state/vault.js";
import { reserve } from "../dist/nodes/sequence.js";
import { hash } from "../dist/protocol/wire.js";
import { map } from "../dist/protocol/binding.js";
import { bindingCommand, reconcileRenewal } from "../dist/wallets/binding.js";

test("install status and policy renewal reconcile the lost original exactly once", async t => {
  const root = mkdtempSync(join(tmpdir(), "aw-install-"));
  const v = new Vault(Buffer.from("disposable test password"), true, join(root,"owner.sqlite"));
  const socket = join(root,"s");
  let phase, result, command;
  const paths = [];
  const server = createServer(async (req,res) => {
    paths.push(req.url);
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const request = JSON.parse(Buffer.concat(chunks).toString());
    const query = map(Buffer.from(request.proof,"base64")).get(1).get(2);
    res.end(JSON.stringify({query_id:query, operation_id:"install", command_hash:command.hash,
      phase, result:Buffer.from(JSON.stringify(result)).toString("base64")}));
  });
  t.after(async () => {
    v.close();
    await new Promise(resolve => server.close(resolve));
    rmSync(root, {recursive:true,force:true});
  });
  await new Promise((resolve,reject) => server.once("error",reject).listen(socket,resolve));
  const manifest = Buffer.from("original manifest");
  const installed = {state:"POLICY_INSTALLED",hash:"0x"+hash("agent-wallet/policy-manifest/v1",manifest).toString("hex")};
  for (const [action,alias] of [["status","A"],["status","B"],["renew","B"]]) {
    const scope = "test/"+alias, app = action+alias;
    const raw = Buffer.from(JSON.stringify({pin:{role:alias==="A"?"local":"policy",environment:"test",instance_id:alias},
      endpoint:"unix://"+socket}));
    v.set("registration/"+alias,hash("",raw).toString("hex"));
    v.set("registration-current/"+alias,raw.toString("base64"));
    const b = {application:app,operation:"install",local:"A",policy:alias==="B"?"B":undefined,
      manifest:manifest.toString("base64")};
    v.set("binding/"+app,b);
    v.set("head/"+scope,{sequence:1,hash:"init"});
    const slot = "binding-command/"+scope+"/install";
    command = reserve(v,scope,slot,()=>({body:"AA==",proof:"AQ==",hash:hash("",Buffer.from(app)).toString("hex")}));
    v.set(slot,command);
    const read = () => action==="renew" ? reconcileRenewal(v,app,b.manifest,alias) : bindingCommand(v,action,app,{});
    phase="UNOBSERVED";
    result=installed;
    if (action==="renew") await assert.rejects(read(),/POLICY_HEAD_UNCONFIRMED/);
    else assert.equal((await read()).phase,"UNOBSERVED");
    assert.deepEqual(v.get("head/"+scope).pending,command);
    phase="COMMITTED";
    if (alias==="B") {
      result={...installed,hash:"mismatch"};
      await assert.rejects(read(),/INSTALLATION_RESULT_MISMATCH/);
      assert.deepEqual(v.get("head/"+scope).pending,command);
      result=installed;
    }
    await read();
    assert.deepEqual(v.get("head/"+scope),{sequence:2,hash:command.hash});
    const receipt=v.get(slot).receipt;
    if(alias==="B")assert.deepEqual(receipt,installed);
    else assert.equal(receipt.phase,"COMMITTED");
    const next=reserve(v,scope,"next",()=>({body:"AA==",proof:"Ag==",hash:"next"}));
    await read();
    assert.deepEqual(v.get("head/"+scope).pending,next);
  }
  assert.ok(paths.length>0 && paths.every(path=>path==="/v1/admin/agent-bindings:installation"));
});
