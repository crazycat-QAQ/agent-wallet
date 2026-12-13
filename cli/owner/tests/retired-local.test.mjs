import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { mkdtempSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { Vault } from "../dist/state/vault.js";
import { readNode, checkSecretRecipient } from "../dist/nodes/registry.js";
import { post } from "../dist/nodes/transport.js";
import { fields, encode, hash } from "../dist/protocol/wire.js";
import { map } from "../dist/protocol/binding.js";
import { activeTask, activeConfig, recoveryKey, loadTask } from "../dist/wallets/tasks.js";
import { expectedBackup } from "../dist/wallets/recovery-catalog.js";
import { backupCheck } from "../dist/wallets/backup-check.js";
import { unlockMPC } from "../dist/wallets/mpc-unlock.js";
import { changePassword } from "../dist/wallets/password.js";

test("MPC replacement fences old A and uses verified A2/B configuration for management", async t => {
  const root=mkdtempSync(join(tmpdir(),"owner-replaced-")), socket=join(root,"node");
  const v=new Vault(Buffer.from("disposable test password"),true,join(root,"owner.sqlite"));
  const sent=[];
  const server=http.createServer(async(req,res)=>{
    const chunks=[];
    for await (const chunk of req) chunks.push(chunk);
    const data=JSON.parse(Buffer.concat(chunks).toString());
    sent.push(data);
    if(!data.body){res.end("{}");return;}
    const body=Buffer.from(data.body,"base64"), q=map(body), alias=q.get(5), id=q.get(7);
    res.end(JSON.stringify({instance_id:alias,environment:"test",wallet_id:q.get(6),role:alias==="B"?"policy":"local",
      package_hash:q.get(16).toString("hex"),query_id:id,health:{state:"VERIFIED",operation_id:id},
      body_hash:hash("agent-wallet/local-management-body/v1\0",body).toString("hex")}));
  });
  t.after(async()=>{
    v.close();
    await new Promise(resolve=>server.close(resolve));
    rmSync(root,{recursive:true,force:true});
  });
  await new Promise((resolve,reject)=>server.once("error",reject).listen(socket,resolve));
  for(const alias of ["A","A2","B","oldAlias"]){
    const raw=Buffer.from(JSON.stringify({pin:{environment:"test",instance_id:alias==="oldAlias"?"A":alias,
      role:alias==="B"?"policy":"local"},endpoint:"unix://"+socket}));
    v.set("registration/"+alias,hash("",raw).toString("hex"));
    v.set("registration-current/"+alias,raw.toString("base64"));
  }
  const task={id:"C",wallet:"W1",aliases:["A","B"],pair:{id:"original"},binding:{keyRef:"K",wire:"old"}};
  v.set("task/C",task);
  const oldA=readNode(v,"A"), alias=readNode(v,"oldAlias"), next=readNode(v,"A2");
  v.saveRecoveryKey(oldA.pin,"W1","C",Buffer.alloc(32,3));
  v.set("recovery/R",{wallet:"W1",oldLocal:"A",freeze:{Environment:"test"}});
  assert.throws(()=>checkSecretRecipient(alias,"W1"),/RETIRED_WALLET_NODE/);
  assert.doesNotThrow(()=>checkSecretRecipient(oldA,"W2"));
  assert.doesNotThrow(()=>checkSecretRecipient(next,"W1"));
  await assert.rejects(post(oldA,"/verify",{sealed_input:"original"},"POST","W1"),/RETIRED_WALLET_NODE/);
  await assert.rejects(changePassword(v,"change-password","W1",{node:"A",operation:"P1"}),/RETIRED_WALLET_NODE/);
  const stale=await backupCheck(v,"verify-backup","W1",{task:"C",node:"A",operation:"V1"});
  assert.equal(stale.nodes[0].reason,"RETIRED_WALLET_NODE");
  assert.deepEqual(sent,[]);
  const session="42".repeat(32),config="39".repeat(32),expires=Date.now()+60000;
  const wire=encode(fields(...Array(13).fill(0),3,null,1,expires)).toString("base64");
  const current={task:"C",aliases:["A2","B"],pair:"new",wire,config};
  v.set("pair/test/A2/B",{id:"new",wire:"pair"});
  v.set("replacement/R",{id:session,wireBinding:wire});
  v.set("active-binding/C",{wire:"previous renewal"});
  v.set("active-config/C",{config:"before replacement",session:"previous refresh"});
  v.set("mpc-created/test/A/W1","C");
  for(const node of current.aliases){
    v.set("recovered-wallet/test/"+node+"/W1",current);
    v.set("replacement-evidence/"+session+"/"+node,{Statements:[1,2].map(n=>({Package:Array(32).fill(n)}))});
  }
  for(const node of task.aliases)v.set("commit/C/"+node,{commit:{root:"root",chain:"chain",config:"original",backup:"old"}});
  assert.deepEqual(loadTask(v,"C"),task);
  const active=activeTask(v,"C");
  assert.deepEqual(active.aliases,current.aliases);
  assert.equal(active.pair.id,"new");
  assert.equal(active.binding.expires,expires);
  assert.equal(activeConfig(v,active).config,config);
  assert.deepEqual(recoveryKey(v,active,0),Buffer.alloc(32,3));
  assert.throws(()=>expectedBackup(v,active,"A"),/WALLET_SCOPE_MISMATCH/);
  await assert.rejects(unlockMPC(v,"W1",{node:"A"}),/COMMITTED_CREATION_TASK_REQUIRED/);
  const health=await backupCheck(v,"backup-health","W1",{task:"C","wallet-version":"10"});
  assert.deepEqual(health.nodes.map(n=>n.alias),current.aliases);
  assert.deepEqual(health.nodes.map(n=>n.result.package_hash),["01".repeat(32),"02".repeat(32)]);
  assert.equal(sent.length,2);
  for(const m of sent)assert.equal(map(Buffer.from(m.body,"base64")).get(20).toString("hex"),config);
  v.set("active-binding/C",{wire:"renewed",pair:"new"});
  v.set("active-config/C",{config:"refreshed",session:"F2",pair:"new"});
  v.set("refresh-evidence/F2/A2",{raw:{Statements:[{Package:Array(32).fill(7)}]}});
  const after=activeTask(v,"C");
  assert.equal(after.binding.wire,"renewed");
  assert.equal(activeConfig(v,after).config,"refreshed");
  assert.equal(expectedBackup(v,after,"A2").backup,"07".repeat(32));
});
