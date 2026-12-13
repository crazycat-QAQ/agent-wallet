import assert from "node:assert/strict";
import { test } from "node:test";
import { closeSync, mkdtempSync, openSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Vault } from "../dist/state/vault.js";
import { changePassword } from "../dist/wallets/password.js";
import { hash } from "../dist/protocol/wire.js";
import { map } from "../dist/protocol/binding.js";

test("autofill and the change command use one version read and reject concurrent local changes", async t => {
  const root=mkdtempSync(join(tmpdir(),"aw-pw-")), socket=join(root,"s"), file=join(root,"next");
  const v=new Vault(Buffer.from("disposable test password"),true,join(root,"owner.sqlite"));
  const pin=JSON.parse(readFileSync(new URL("../../../protocol/testdata/owner-remote-management-v1/vectors.json",import.meta.url))).pins.A;
  const key="wallet-password/test/A/W1", paths=[];
  let conflict=true;
  const server=createServer(async (req,res)=>{
    paths.push(req.url);
    const chunks=[];
    for await (const chunk of req) chunks.push(chunk);
    const packet=JSON.parse(Buffer.concat(chunks)), raw=Buffer.from(packet.body,"base64"), body=map(raw);
    const scope={environment:"test",role:"local",instance_id:"A",wallet_id:"W1"};
    if (req.url.endsWith(":protector-status")) {
      if (conflict) v.set(key,{...v.get(key),pending:"another-change"});
      res.end(JSON.stringify({...scope,current_version:"3",query_id:body.get(7)}));
      return;
    }
    const query=req.url.endsWith("operations:read");
    const original=query?body.get(5):raw;
    assert.equal(map(original).get(10),3);
    res.end(JSON.stringify({version:1,environment:"test",role:"local",instance_id:"A",operation_id:"P1",
      query_id:query?body.get(4):"P1",body_hash:hash("agent-wallet/local-management-body/v1\0",original).toString("hex"),
      phase:query?"UNOBSERVED":"COMPLETED",result:query?null:{
        wallet_id:"W1",applied_version:"4",current_version:"4",cleanup:"COMPLETE"}}));
  });
  writeFileSync(file,"test-new\n",{mode:0o600});
  const fd=openSync(file,"r");
  t.after(async()=>{
    closeSync(fd);
    v.close();
    await new Promise(resolve=>server.close(resolve));
    rmSync(root,{recursive:true,force:true});
  });
  await new Promise((resolve,reject)=>server.once("error",reject).listen(socket,resolve));
  const raw=Buffer.from(JSON.stringify({pin,endpoint:"unix://"+socket}));
  v.set("registration/A",hash("",raw).toString("hex"));
  v.set("registration-current/A",raw.toString("base64"));
  v.set("head/test/A",{sequence:0,hash:"00".repeat(32)});
  const credential={version:"3",value:Buffer.from("test-old").toString("base64"),remember:true};
  const run=()=>changePassword(v,"change-password","W1",{node:"A",operation:"P1","new-password-fd":String(fd)});
  v.set(key,credential);
  await assert.rejects(run(),/UNLOCK_REQUIRED/);
  assert.deepEqual(paths,["/v1/admin/wallets/W1:protector-status"]);
  assert.equal(v.get("head/test/A").pending,undefined);
  conflict=false;
  paths.length=0;
  v.set(key,credential);
  assert.equal((await run()).phase,"COMPLETED");
  assert.deepEqual(paths,["/v1/admin/wallets/W1:protector-status","/v1/admin/operations:read","/v1/admin/wallets/W1:change-protector"]);
  assert.equal(v.get(key).version,"4");
});
