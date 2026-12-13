import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";

const output = new URL("../dist/commands/output.js", import.meta.url).href;
test("terminal plan review distinguishes a trusted call from an ordinary transfer", async () => {
  const {agentSummary} = await import("../dist/commands/summary.js");
  const calldata="0xa9059cbb"+"11".repeat(64);
  const plan={request_id:"R9a",state:"PREPARED",nonce:9n,plan_hash:"aa".repeat(32),
    replacement:"speedup",source_request_id:"R9",deadline:"2026-10-01T12:00:00.000000000Z",
    intent:{kind:"contract",recipient:"0x"+"11".repeat(20),amount_base_units:"0",decimals:18},
    transaction:{chain_id:"8453",from:"0x"+"22".repeat(20),calldata,gas_limit:100000,
      max_fee_per_gas_wei:5000000000n,max_priority_fee_per_gas_wei:1000000000n},
    fee_quote:{total_fee:"111000"}};
  const summary=agentSummary("transaction",plan);
  for (const detail of ["Trusted contract call",calldata,"Nonce 9","speedup for R9","Gas limit 100000",
      "Max fee 5000000000","Priority cap 1000000000","Estimated fee 111000",plan.deadline,plan.plan_hash])
    assert.ok(summary.includes(detail),detail);
});

test("terminal transaction status separates a finalized revert, a competing winner and quarantine", async () => {
  const {agentSummary} = await import("../dist/commands/summary.js");
  const tx={request_id:"R9",state:"SIGNED",nonce_finalized:true,finalized:true,execution_status:"EXECUTED",
    receipt_success:false,actual_fee_wei:"1000",reserved_fee_wei:"2000",winner_hash:"0x"+"33".repeat(32)};
  const status=transaction=>agentSummary("status",{transaction});
  assert.match(status(tx), /Execution failed/);
  const other=status({...tx,execution_status:"SUPERSEDED",receipt_success:undefined});
  assert.ok(other.includes(tx.winner_hash));
  assert.match(other,/Another transaction won/);
  assert.doesNotMatch(other,/Execution succeeded|Execution failed/);
  const quarantine=status({...tx,recovery_required:true,receipt_success:true,token_transfer_proven:true});
  assert.match(quarantine,/recovery required/);
  assert.doesNotMatch(quarantine,/Execution succeeded|released|verified the token|Actual fee/);
});
test("terminal profile list is countable and JSON retains the same fields through pipes",()=>{
  const render=(tty,json)=>{
    const script=`import {success} from "${output}"; Object.defineProperty(process.stdout,"isTTY",{value:${tty}});
      success("profile_list",{profiles:["personal","business"]},${json})`;
    const child=spawnSync(process.execPath,["--input-type=module","-e",script],{encoding:"utf8"});
    assert.equal(child.status,0,child.stderr);
    return child.stdout;
  };
  const text=render(true,false);
  assert.match(text,/profiles \(2\)\n +1\. +personal\n +2\. +business/);
  const pretty=render(true,true), compact=render(false,true);
  assert.match(pretty,/\n  "profiles":/);
  assert.equal(compact.trim().split("\n").length,1);
  assert.deepEqual(JSON.parse(pretty),JSON.parse(compact));
});

test("Agent terminal separates wallet, address, proof expiry and remaining quota",async()=>{
  const {agentSummary}=await import("../dist/commands/summary.js");
  const chain_id="11155111", token="0x1c7d4b196cb0c7b01d743fbc6116a902379c7238";
  const wallet={wallet_id:"W1",mode:"mpc_2of2",agent_id:"bot",policy_version:"1",chains:[{chain_id}]};
  const wallets=agentSummary("wallet_list",{wallets:[wallet]});
  assert.match(wallets,/Wallet W1 · MPC 2 of 2/);
  assert.match(wallets,/Agent +bot/);
  assert.match(wallets,/Sepolia/);
  const proof=agentSummary("binding_proof",{application_id:"APP1",state:"PROVED",manifest_hash:"abc",proof_expires_at:1797057869105});
  assert.match(proof,/Proof expires +.*2026/);
  for (const stage of ["address_list","address_derived"]){
    const item={address:"0x"+"1".repeat(40),address_id:"addr-"+"f".repeat(64)};
    const text=agentSummary(stage,{...item,chain_id,wallet_id:"W1",addresses:stage==="address_list"?[item]:undefined});
    assert.ok(text.includes(item.address)&&text.includes(item.address_id));
  }
  const quota=agentSummary("quota",{wallet_id:"W1",chains:[{chain_id,outstanding_slots_remaining:0,outstanding_slots_limit:5,
    transactions_remaining:0,native_remaining:"5000000000000000",gas_remaining:"0",tokens_remaining:{[token]:"5000000"}}],
    asset_units:[{chain_id,native_unit:{decimals:18},tokens:[{contract:token,unit:{decimals:6}}]}]});
  for(const text of ["0/5","0.005 ETH","0 ETH","5 USDC",token]) assert.ok(quota.includes(text),text);
  assert.match(quota,/Transactions left +0/);
});
const cases = [
  ["success('confirmation_accepted',{nonce:parseWire('9007199254740993')},true)", 0, "confirmation_accepted"],
  ["failure(new Error('USAGE'),true)", 2, "USAGE"],
  ["failure(nodeRejection({error:{code:'INVALID_ARGUMENT',message:secret}}),true)", 1, "NODE_REJECTED"],
  ["failure(nodeRejection({error:{code:'WALLET_LOCKED',message:secret}}),true)", 1, "OWNER_REQUIRED"],
  ["failure(nodeRejection({error:{code:'COMMIT_UNKNOWN',message:secret}}),true)", 3, "RESULT_UNKNOWN"],
  ["failure(nodeRejection({error:{code:secret}}),true)", 1, "NODE_REJECTED"],
  ["failure(new Error(secret),true)", 1, "OPERATION_FAILED"],
];
for (const [expression, status, code] of cases) {
  test("terminal result " + expression, () => {
    const secret = "canary-pw https://user:canary@host/ private-key raw-tx";
    const script = "import { success, failure, parseWire, nodeRejection } from " + JSON.stringify(output)
      + "; const secret=" + JSON.stringify(secret) + "; " + expression;
    const result = spawnSync(process.execPath, ["--input-type=module","-e",script], {encoding:"utf8"});
    assert.equal(result.status, status, result.stderr);
    const body = JSON.parse(result.stdout);
    assert.equal(body.stage ?? body.error.code,code);
    if (status === 0) assert.equal(body.nonce,"9007199254740993");
    if (status === 3) assert.equal(body.error.walletd_code,"COMMIT_UNKNOWN");
    if (code === "OWNER_REQUIRED") assert.equal(body.error.next_action,"owner_action");
    assert.doesNotMatch(result.stdout + result.stderr,/canary|private-key|raw-tx/);
  });
}

test("quota summary shows remaining slots against the policy limit and supports older nodes",async()=>{
  const {agentSummary}=await import("../dist/commands/summary.js");
  const row={chain_id:"11155111",outstanding_slots_remaining:0,native_remaining:"0"};
  const summary=chain=>agentSummary("quota",{wallet_id:"W1",chains:[chain]});
  assert.match(summary({...row,outstanding_slots_limit:1}),/Available transaction slots 0\/1/);
  assert.match(summary(row),/Available transaction slots 0 \(limit unavailable\)/);
});

test("wallet summary shows policy recipients, token limits and trusted calls alongside leases", async () => {
  const {agentSummary} = await import("../dist/commands/summary.js");
  const recipient = "0x" + "1".repeat(40), trusted = "0x" + "2".repeat(40);
  const usdc = "0x1c7d4b196cb0c7b01d743fbc6116a902379c7238";
  const wallet = {wallet_id: "W1", mode: "mpc_2of2", policy_version: "3",
    leases: {local: {instance_state: "UNSEALED", wallet_state: "LOCKED"}},
    chains: [{chain_id: "11155111", native_unit: {decimals: 18},
      tokens: [{contract: usdc, unit:{decimals:6}, amount:{per_transaction:"2000000", per_window:"5000000"}}],
      spending_rules: {allow_native_transfer: true, native_amount: {per_transaction: "1000000000000000", per_window:"5000000000000000"},
        recipients: [recipient], denied: [], trusted: [{contract:trusted, methods:"all_methods", accounting:"outer_transaction_only"}]}}]};
  const summary = agentSummary("wallet_show", {wallet});
  for (const detail of ["Policy v3", "LOCKED", recipient, trusted, usdc, "2 USDC", "5 USDC", "0.001 ETH", "all_methods", "outer_transaction_only"])
    assert.ok(summary.includes(detail), detail);
  assert.match(summary, /Blocked addresses \(0\)/);
  const older = agentSummary("wallet_show", {wallet:{...wallet, chains:[{chain_id:"11155111", tokens:[]}]}});
  assert.match(older, /Policy rules unverified/);
  assert.doesNotMatch(older, /Allowed recipients \(0\)/);
});

test("pending policy reports the historical version without granting a current policy", () => {
  const script = "import {failure,nodeRejection} from " + JSON.stringify(output)
    + "; failure(nodeRejection({error:{code:'POLICY_SYNC_PENDING',blocked_reason:'PEER_HEAD_UNVERIFIED',"
    + "last_verified_policy_version:'2',last_verified_at_ms:1796880000000}}),true)";
  const result = spawnSync(process.execPath, ["--input-type=module", "-e", script], {encoding:"utf8"});
  assert.equal(result.status, 1);
  const {error} = JSON.parse(result.stdout);
  assert.equal(error.code, "POLICY_SYNC_PENDING");
  assert.equal(error.last_verified_policy_version, "2");
  assert.equal(error.last_verified_at_ms, 1796880000000);
  assert.equal(error.blocked_reason, "PEER_HEAD_UNVERIFIED");
  assert.match(error.message, /Last verified v2/);
});

test("payment summary names the blocked side and separates ledger slots from the receipt", async () => {
  const {agentSummary} = await import("../dist/commands/summary.js");
  const tx = {request_id:"R9", state:"AGENT_CONFIRMED", from:"0x"+"1".repeat(40),
    blocked_reason:"POLICY_WALLET_LOCKED", next_action:"owner_unlock_policy_wallet"};
  const blocked = agentSummary("transaction_status", {transaction:tx});
  assert.match(blocked, /Agent confirmed the payment plan/);
  assert.match(blocked, /Ask the Owner to unlock the wallet share on B/);
  const paid = agentSummary("transaction_status", {transaction:{...tx, state:"SIGNED", blocked_reason:undefined, next_action:undefined},
    agent_rpc_observation:{state:"EXECUTION_SUCCEEDED"}, quota_observation:{state:"VERIFIED",outstanding_slots_remaining:0,outstanding_slots_limit:1}});
  assert.match(paid, /From 0x1{40}/);
  assert.match(paid, /On-chain execution succeeded/);
  assert.match(paid, /Available transaction slots 0\/1/);
});
