import test from "node:test";
import assert from "node:assert/strict";
import {randomBytes} from "node:crypto";
import {mkdtempSync,rmSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {Vault,publicKey} from "../dist/state/vault.js";
import {exportHandover} from "../dist/state/handover.js";
import {sendFromCurrentController,readNode,register,target} from "../dist/nodes/registry.js";
import {readFileSync,statSync,writeFileSync} from "node:fs";
import {createHash} from "node:crypto";
import {reserve,acknowledge} from "../dist/nodes/sequence.js";

test("node registration distinguishes a newly created file from an existing identical one", t => {
  const root = mkdtempSync(join(tmpdir(), "owner-registration-"));
  const previous = process.env.XDG_CONFIG_HOME;
  process.env.XDG_CONFIG_HOME = root;
  t.after(() => {
    if (previous === undefined) delete process.env.XDG_CONFIG_HOME;
    else process.env.XDG_CONFIG_HOME = previous;
    rmSync(root, {recursive:true, force:true});
  });
  const recipient = randomBytes(32);
  const pin = {role:"local", environment:"sepolia", instance_id:"A", device_id:"device-A", device_version:1,
    device_public_key:randomBytes(32).toString("base64"), recipient_version:1, recipient_public_key:recipient.toString("base64"),
    recipient_id:createHash("sha256").update("agent-wallet/owner-recipient/x25519/v1\0").update(recipient).digest("hex")};
  const bytes = JSON.stringify(pin), path = join(root, "pin.json");
  writeFileSync(path, bytes);
  const options = {pin:path, role:pin.role, environment:pin.environment, instance:"A", endpoint:"https://node.example",
    fingerprint:createHash("sha256").update(bytes).digest("hex")};
  const vault = new Vault(Buffer.from("temporary test password"), true, join(root,"owner.sqlite"));
  try {
    const first = register(vault, "A", options);
    assert.equal(first.created, true);
    assert.equal(first.registration_sha256, createHash("sha256").update(readFileSync(target("A"))).digest("hex"));
    const file = statSync(target("A"), {bigint:true});
    assert.deepEqual(first.created_file, {device:String(file.dev), inode:String(file.ino), ctime_ns:String(file.ctimeNs)});
    const {created_file, ...registration} = first;
    assert.deepEqual(register(vault, "A", options), {...registration, created:false});
  } finally { vault.close(); }
});

test("independent encrypted Owner identity, preservation and per-node pending commands",t=>{
  process.umask(0o077);
  const root=mkdtempSync(join(tmpdir(),"owner-"));
  process.env.XDG_DATA_HOME=root;
  t.after(()=>{delete process.env.XDG_DATA_HOME;rmSync(root,{recursive:true,force:true});});
  let v=new Vault(Buffer.from("temporary test password"),true);
  const pub=publicKey(v.identity);
  v.close();
  assert.throws(()=>new Vault(Buffer.from("other password"),true));
  v=new Vault(Buffer.from("temporary test password"),true);
  assert.deepEqual(publicKey(v.identity),pub);
  v.set("head/test/A",{sequence:1,hash:"init"});
  const signed=reserve(v,"test/A","read",(n,h)=>({body:String(n),proof:h,hash:"second"}));
  assert.equal(signed.body,"2");
  assert.throws(()=>reserve(v,"test/A","write",()=>{throw Error("unused")}),/PENDING/);
  assert.deepEqual(reserve(v,"test/A","read",()=>{throw Error("unused")}),signed);
  acknowledge(v,"test/A",signed,()=>v.set("receipt","ok"));
  assert.equal(v.get("receipt"),"ok");
  assert.deepEqual(v.get("head/test/A"),{sequence:2,hash:"second"});
  v.close();
});

test("recovery keys survive reopen and authenticate their node and task scope",t=>{
  process.umask(0o077);
  const root=mkdtempSync(join(tmpdir(),"owner-recovery-"));
  process.env.XDG_DATA_HOME=root;
  t.after(()=>{delete process.env.XDG_DATA_HOME;rmSync(root,{recursive:true,force:true});});
  const a={environment:"test",instance_id:"A"}, b={...a,instance_id:"B"};
  const keyA=randomBytes(32), keyB=randomBytes(32);
  const pass=Buffer.from("disposable owner test");
  let v=new Vault(pass,true);
  v.transaction(()=>{
    v.saveRecoveryKey(a,"W1","CREATE1",keyA);
    v.saveRecoveryKey(b,"W1","CREATE1",keyB);
  });
  v.close();
  v=new Vault(pass,false);
  try {
    assert.ok(keyA.equals(v.readRecoveryKey(a,"W1","CREATE1")));
    assert.ok(keyB.equals(v.readRecoveryKey(b,"W1","CREATE1")));
    assert.equal(v.readRecoveryKey(a,"W1","older-task"),undefined);
    const ciphertext=v.db.prepare("SELECT value FROM vault WHERE name=?").get("recovery-key/test/A/W1/CREATE1").value;
    assert.equal(ciphertext.length,12+16+32);
    assert.ok(!Buffer.from(ciphertext).includes(keyA));
    v.db.prepare("UPDATE vault SET value=? WHERE name=?").run(ciphertext,"recovery-key/test/B/W1/CREATE1");
    assert.throws(()=>v.readRecoveryKey(b,"W1","CREATE1"));
  } finally {v.close();keyA.fill(0);keyB.fill(0);pass.fill(0);}
});

test("a controller opened before handover cannot queue a new write or send a saved request",t=>{
  process.umask(0o077);
  const root=mkdtempSync(join(tmpdir(),"owner-handover-"));
  process.env.XDG_DATA_HOME=root;process.env.XDG_CONFIG_HOME=root;
  t.after(()=>{delete process.env.XDG_DATA_HOME;delete process.env.XDG_CONFIG_HOME;rmSync(root,{recursive:true,force:true});});
  const pass=Buffer.from("controller test password"), current=new Vault(pass,true), other=new Vault(pass,false);
  try {
    const raw=JSON.stringify({pin:{environment:"test",instance_id:"A"},endpoint:"unix:/test-A"});
    writeFileSync(target("A"),raw);
    current.set("registration/A",createHash("sha256").update(raw).digest("hex"));
    const n=readNode(other,"A");
    current.set("rotation/active",{operation:"rotate-1"});
    assert.throws(()=>sendFromCurrentController(n,()=>assert.fail("old task sent during rotation")),/OWNER_ROTATION_PENDING/);
    assert.throws(()=>exportHandover(current,join(root,"during-rotation"),pass),/OWNER_ROTATION_PENDING/);
    let sent=false;
    sendFromCurrentController(readNode(other,"A","rotate-1"),()=>{sent=true});
    assert.equal(sent,true);
    current.remove("rotation/active");
    exportHandover(current,join(root,"archive"),Buffer.from("migration test password"));
    assert.throws(()=>other.set("task/late",{}),/OLD_OWNER_STOPPED/);
    assert.throws(()=>sendFromCurrentController(n,()=>assert.fail("stopped controller sent a packet")),/OLD_OWNER_STOPPED/);
    assert.equal(current.get("task/late"),undefined);
  } finally {other.close();current.close();}
});


test("installation summary names the wallet, version, authority and unverified node",async()=>{
  const {ownerSummary}=await import("../dist/output.js");
  assert.equal(ownerSummary({state:"POLICY_INSTALLED",wallet_id:"W1",policy_version:"2",installed_on:"B",sync_unverified_on:"A"}),
    "Policy v2 for W1 installed on B. Sync on A is unverified.");
});

test("creation summary distinguishes a saved backup from an unverified one", async () => {
  const {ownerSummary} = await import("../dist/output.js");
  const summary = ownerSummary({wallet: "W1", task_id: "CREATE1", state: "CREATE_COMMITTED", nodes: [
    {alias: "A", phase: "WALLET_ACTIVE", backup_catalog: {state: "SAVED"}},
    {alias: "B", phase: "CREATE_COMMITTED", backup_catalog: {state: "PENDING", reason: "BACKUP_NOT_IN_INVENTORY"}}
  ]});
  assert.match(summary, /A[^\n]*Backup registered/);
  assert.match(summary, /B[^\n]*Backup registration unverified/);
  assert.doesNotMatch(summary, /B[^\n]*Backup registered/);
});

test("task events print each node's binding and MPC events and distinguish an empty page", async () => {
  const {ownerSummary} = await import("../dist/output.js");
  const summary = ownerSummary({wallet: "W1", task_id: "CREATE1", nodes: [
    {alias: "A", phase: "WALLET_ACTIVE", binding_cursor: 7, mpc_cursor: 5,
      binding_events: [{cursor: 7, phase: "CREATE_COMMITTED"}],
      mpc_events: [{cursor: 4, kind: "SESSION_STATE", session_state: "RUNNING", updated_at: 1796889628177},
                   {cursor: 5, kind: "SESSION_STATE", session_state: "COMPLETED", updated_at: 1796889633155}]},
    {alias: "B", phase: "CREATE_COMMITTED", binding_cursor: 6, mpc_cursor: 5, binding_events: [], mpc_events: []}
  ]});
  assert.match(summary, /A  .*\n  Binding #7  Key generation committed\n  MPC #4  Generating MPC keys[^\n]*\n  MPC #5  MPC key generation complete/);
  assert.match(summary, /2026-12-10T08:00:28.177Z/);
  assert.match(summary, /B  .*\n  No new events · Binding cursor 6 · MPC cursor 5/);
  const offline = ownerSummary({task_id: "CREATE1", wallet: "W1", nodes: [
    {alias: "B", phase: "UNCONFIRMED", reason: "NODE_QUERY_FAILED"}
  ]});
  assert.match(offline, /B  Unverified  NODE_QUERY_FAILED/);
  assert.doesNotMatch(offline, /No new events/);
});

test("usage summary distinguishes ledger balances from an unverified wallet", async () => {
  const {ownerSummary} = await import("../dist/output.js");
  const usdc = "0x1c7d4b196cb0c7b01d743fbc6116a902379c7238";
  const summary = ownerSummary({wallets: [
    {wallet_id:"W1", node:"B", state:"VERIFIED", as_of:"2026-12-10T10:47:54Z", policy_version:"3", ledger_version:"9",
      chains:[{chain_id:"11155111", window:"rolling_24h", transactions_remaining:"3",
        outstanding_slots_remaining:"0", outstanding_slots_limit:"1", assets:[
          {asset:usdc, decimals:6, per_transaction:"2000000", per_window:"5000000", used:"0", reserved:"2000000", available:"3000000"},
          {asset:"gas", decimals:18, available:"1250000000000000", reserved:"0", used:"0", per_transaction:"250000000000000", per_window:"1250000000000000"}]}],
      entries:[{request_id:"R9", chain_id:"11155111", agent_id:"K1", address:"0x0000000000000000000000000000000000000009",
        state:"EXPOSURE_LOCKED", token:usdc, amount:"2000000", decimals:6}], next_after:"R9"},
    {wallet_id:"W2", node:"A", state:"UNCONFIRMED", reason:"NODE_UNAVAILABLE", last_verified_at:"2026-12-09T10:00:00Z"}
  ]});
  for (const detail of ["W1", "B", "Policy v3", "Rolling 24 hours", "Available transaction slots 0/1", usdc, "Available 3", "Reserved 2", "0.00125 ETH", "R9", "--after R9", "W2", "Unverified", "2026-12-09T10:00:00Z"])
    assert.ok(summary?.includes(detail), detail);
  assert.doesNotMatch(summary.split("W2")[1], /Available/);
  assert.match(summary, /R9[^\n]*Agent K1[^\n]*From 0x0000000000000000000000000000000000000009/);
});
