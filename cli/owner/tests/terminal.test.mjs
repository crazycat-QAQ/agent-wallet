import test from "node:test";
import assert from "node:assert/strict";
import {spawnSync} from "node:child_process";
import {ownerSummary} from "../dist/output.js";

test("Owner terminal shows the wallet ID, version and lock without the root key arrays",()=>{
  const output=ownerSummary({operation_id:"HD-Q3",wallet:{wallet_id:"HD1",state:"ACTIVE",version:7,
    unlocked:false,root:{ChainCode:[1,2,3]},capabilities:["wallet.read"]}});
  assert.match(output,/Wallet ID +HD1/);
  assert.match(output,/Version +7/);
  assert.match(output,/Lock status +LOCKED/);
  assert.doesNotMatch(output,/ChainCode|undefined/);
  const unlock=ownerSummary({operation_id:"HD-U1",instance_id:"A",phase:"COMPLETED",result:{wallet_id:"HD1",lease_issued:true}});
  assert.match(unlock,/HD-U1 · COMPLETED/);
  assert.match(unlock,/Unlock lease +Issued/);
  assert.match(ownerSummary({state:"LEASE_ISSUED",wallet_id:"W1",instance_id:"B",operation_id:"U1",expires_at:1797067824000}),/Expires +.*2026/);
});

test("backup receipts keep hashes and location failures visible without dumping recovery packets",()=>{
  const output=ownerSummary({operation_id:"P1",instance_id:"A",phase:"COMPLETED",
    result:{wallet_id:"HD1",package_hash:"digest",package:"large-ciphertext"}});
  assert.match(output,/digest/);
  assert.doesNotMatch(output,/large-ciphertext/);
  const status=ownerSummary({wallet:"W1",nodes:[
    {alias:"A",result:{package_hash:"digest",health:{state:"UNAVAILABLE",locations:{local:"READABLE",remoteId:"UNAVAILABLE"}}}},
    {alias:"B",result:{phase:"COMPLETED",result:{package_hash:"second",state:"VERIFIED"}}}
  ]});
  for(const text of ["A  Backup UNAVAILABLE","READABLE","remoteId","B  Backup VERIFIED","second"]) assert.ok(status.includes(text),text);
});

test("policy compilation shows limits, recipients and manifest separately from installation",()=>{
  const address="0x"+"2".repeat(40);
  const output=ownerSummary({wallet_id:"W1",instance_id:"A",local_instance_id:"A2",policy_version:"1",manifest_hash:"abc",policy:{
    agentID:"bot",agentPublicKey:"a5".repeat(32),agentStatus:"SUSPENDED",scopes:["wallet.read"],rules:{window:"rolling_24h",count:"100",rate:["60","10"],
    chains:[{chainID:"11155111",allowNative:true,nativeMetadata:["18","1"],nativeValue:["1000000000000000","5000000000000000"],
      fees:["200000","5000000000","2000000000"],outstanding:"5",variants:"3",recipients:[address],trusted:[address]}]}}});
  for(const text of ["compiled","0.001 ETH","0.005 ETH","10 per 60 seconds","5 gwei",address,"abc","wallet.read",
    "a5".repeat(32),"SUSPENDED","All methods","A2","Policy origin"])
    assert.ok(output.includes(text),text);
  assert.doesNotMatch(output,/undefined|\[object Object\]/);
});

test("Owner JSON uses indentation on a terminal and stays compact in pipes",()=>{
  const url=new URL("../dist/main.js",import.meta.url).href;
  const invoke=tty=>spawnSync(process.execPath,["--input-type=module","-e",
    `Object.defineProperty(process.stdout,'isTTY',{value:${tty}});process.argv=['node','wallet-owner','--local-copy','wrong','--json'];await import('${url}')`],{encoding:"utf8"});
  const terminal=invoke(true),pipe=invoke(false);
  assert.equal(terminal.status,1);
  assert.match(terminal.stdout,/\n  "ok": false/);
  assert.equal(pipe.stdout.trim().split("\n").length,1);
  assert.deepEqual(JSON.parse(terminal.stdout),JSON.parse(pipe.stdout));
  assert.equal(JSON.parse(pipe.stdout).error.code,"USAGE");
});
