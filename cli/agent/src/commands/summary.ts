import {record} from "../state/config.js";

const next:Record<string,string>={
 select_profile:"Select an identity with wallet-cli --profile NAME.",
 owner_unlock_local_wallet:"Ask the Owner to unlock the wallet share on A.",owner_unlock_policy_wallet:"Ask the Owner to unlock the wallet share on B.",
 owner_unlock_both_wallets:"Ask the Owner to unlock both wallet shares on A and B.",check_policy_connection:"Check the connection to B. Its current status is unverified.",
 check_local_node:"Check the connection to A.",owner_unseal_local_node:"Ask the node operator to unseal A.",
 reconcile_original_request:"Check both nodes' receipts using the original request ID.",cancel_original_request:"Check and cancel the expired plan using the original request ID.",
 "continue-at-next-nonce":"This nonce has been used. Check the outcome of the original payment.",
 "wait-or-rebroadcast-same-bytes":"Waiting for on-chain evidence. Check the original request ID.",
 "fund-wallet-and-authorize-finite-repair":"Ask the Owner to check the sender's balance and repair authorization.",
 retry_discovery:"Retry wallet discovery shortly.",unlock_agent:"Unlock the local identity in the Agent terminal.",confirm_original_plan:"Ask the Agent to confirm the original payment plan again.",
};
const states:Record<string,string> = {
  ACCEPTED:"A accepted the confirmation", CONFIRMATION_COMMITTED:"A saved the payment confirmation", SIMULATED:"Simulation succeeded",
  INTENT_RECEIVED:"Payment intent received", PREPARED:"Plan ready for confirmation", AGENT_CONFIRMED:"Agent confirmed the payment plan",
  SIGNING_PENDING:"Waiting for signature", SIGNED:"Signed", SIGNATURE_UNKNOWN:"Signing outcome unverified",
  RECOVERY_REQUIRED:"Original request needs recovery", REJECTED:"Rejected", CANCELLED:"Cancelled", EXPIRED:"Expired",
  CONFIRMED:"Confirmed", AUTHORIZED:"Authorized", EXPOSED:"Signature exposure recorded", ABORTED:"Aborted", SETTLED:"Settled",
  NOT_OBSERVED:"Not observed", UNKNOWN:"unverified", PENDING:"Pending", CONFIRMING:"Awaiting finality",
  FINALIZED:"Finalized", SUPERSEDED:"Superseded by another transaction", NONE:"No reservation observed", RESERVED:"Reserved",
  EXPOSURE_LOCKED:"Quota held pending settlement", RELEASED:"Released", EXECUTION_FAILED:"On-chain execution failed",
  EXECUTION_SUCCEEDED:"On-chain execution succeeded", AWAITING_RECEIPT:"Awaiting receipt", UNVERIFIED:"unverified",
  LOCAL_WALLET_LOCKED:"Wallet share locked on A", POLICY_WALLET_LOCKED:"Wallet share locked on B",
  BOTH_WALLETS_LOCKED:"Wallet shares locked on A and B", LOCAL_LEASE_UNKNOWN:"Wallet status on A unverified",
  POLICY_LEASE_UNKNOWN:"Wallet status on B unverified", INSTANCE_SEALED:"Instance A sealed",
  CONFIRMATION_EXPIRED:"Original payment confirmation expired", PLAN_EXPIRED:"Original plan expired",
  RESERVATION_RECEIPT_PENDING:"Waiting for the quota reservation receipt from B", SUBMITTED:"Submitted for broadcast", TIMED_OUT:"Broadcast response timed out", FAILED:"Broadcast failed",
};
function describe(value:unknown) {return states[String(value)] ?? String(value ?? "unverified");}
const networkNames:Record<string,string>={"1":"Ethereum","11155111":"Sepolia","8453":"Base","84532":"Base Sepolia"};
function network(id:unknown) {
  const name=networkNames[String(id)];
  return name ? `${name} (chain ${id})` : `Chain ${id}`;
}
function localTime(ms:unknown) {
  return new Date(Number(ms)).toLocaleString("en-US",{timeZoneName:"short"});
}
function field(label:string,value:unknown) {
  return "  "+label.padEnd(18)+"  "+String(value ?? "unverified");
}
function walletLines(w:Record<string,unknown>) {
  const mode=w.mode==="mpc_2of2"?"MPC 2 of 2":w.mode==="local_hd"?"Local HD":w.mode;
  const lines=[`Wallet ${w.wallet_id} · ${mode} · Policy v${w.policy_version}`];
  if(w.agent_id) lines.push(field("Agent",w.agent_id));
  if(record(w.policy_validity)) lines.push(field("Valid from",localTime(w.policy_validity.not_before_ms)),
    field("Expires",localTime(w.policy_validity.expires_at_ms)));
  return lines;
}
export function nextStep(action:string){return next[action] ?? action;}
function amount(value: unknown, decimals:unknown, unit:string) {
  if (typeof value !== "string" || !/^\d+$/.test(value) || typeof decimals !== "number" ||
      !Number.isInteger(decimals) || decimals < 0 || decimals > 255) return value==null?"unverified":String(value)+" base units";
  const digits=value.padStart(decimals+1,"0");
  const fraction=decimals ? digits.slice(-decimals).replace(/0+$/,"") : "";
  return (decimals ? digits.slice(0,-decimals) : digits)+(fraction?"."+fraction:"")+" "+unit;
}
function formatBalance(value:unknown,meta:Record<string, unknown>|undefined,chain:unknown,token:string) {
  return amount(value,record(meta?.unit)?meta.unit.decimals:undefined,symbol(chain,token));
}
function symbol(chain:unknown,contract?:unknown) {
  if(contract && chain==="11155111" && String(contract).toLowerCase()==="0x1c7d4b196cb0c7b01d743fbc6116a902379c7238")return "USDC";
  if(!contract && ["1","11155111","8453","84532"].includes(String(chain)))return "ETH";
  return contract ? "Token" : "native asset";
}

function settlementLines(t:Record<string,unknown>) {
  if (t.recovery_required === true || t.execution_status === "RECOVERY_REQUIRED") {
    return ["Wallet recovery required. Previous settlement evidence is unverified."];
  }
  if (t.nonce_finalized !== true) return [];
  const lines = ["Nonce finalized"];
  if (t.execution_status === "EXECUTED" && t.finalized === true) {
    lines.push(t.receipt_success === true ? "Wallet receipt · Execution succeeded" :
      t.receipt_success === false ? "Wallet receipt · Execution failed" : "Wallet receipt · Execution unverified");
  } else if (t.execution_status === "SUPERSEDED") {
    lines.push("Another transaction won this nonce.");
  } else {
    lines.push("Execution of this request is unverified.");
  }
  if (t.winner_hash) lines.push("Winning transaction hash "+t.winner_hash);
  return lines;
}

function policyLines(chain: Record<string, unknown>): string[] {
  const lines = ["",network(chain.chain_id)];
  const rules = chain.spending_rules;
  if (!record(rules)) return [...lines, "  Policy rules unverified"];
  const native = record(chain.native_unit) ? chain.native_unit.decimals : undefined;
  if (record(rules.native_amount)) {
    const unit = symbol(chain.chain_id);
    lines.push(field("Native transfers",rules.allow_native_transfer ? "Allowed" : "Disabled"),
      field("Per transfer",amount(rules.native_amount.per_transaction,native,unit)),
      field("Window limit",amount(rules.native_amount.per_window,native,unit)));
  }
  if(record(rules.fee_policy)){
    const fee=rules.fee_policy,unit=symbol(chain.chain_id);
    lines.push(field("Policy window",fee.window==="rolling_24h"?"Rolling 24 hours":"UTC day"),
      field("Gas budget",amount(fee.budget_per_transaction,native,unit)+" per transaction"),
      field("Gas per window",amount(fee.budget_per_window,native,unit)));
  }
  for (const [label, list] of [["Allowed recipients", rules.recipients], ["Blocked addresses", rules.denied]] as const) {
    if (Array.isArray(list)) lines.push(`  ${label} (${list.length})`, ...list.map(address => "    " + address));
  }
  if (Array.isArray(chain.tokens)) {
    lines.push(`  Allowed tokens (${chain.tokens.length})`);
    for (const token of chain.tokens.filter(record)) {
      const decimals = record(token.unit) ? token.unit.decimals : undefined;
      const unit = symbol(chain.chain_id,token.contract);
      lines.push(`    ${token.contract}`);
      if(record(token.amount)) lines.push("    "+amount(token.amount.per_transaction,decimals,unit)+" per transfer · "+
        amount(token.amount.per_window,decimals,unit)+" per window");
    }
  }
  if (Array.isArray(rules.trusted)) {
    lines.push(`  Trusted contracts (${rules.trusted.length})`);
    for (const t of rules.trusted.filter(record)) lines.push(`    ${t.contract}`,`    Methods ${t.methods} · Accounting scope ${t.accounting}`);
  }
  return lines;
}

export function agentSummary(stage:string, f:Record<string,unknown>):string|undefined {
  if(stage==="profile_list" && Array.isArray(f.profiles)){
    return f.profiles.length ? [`Agent profiles (${f.profiles.length})`,...f.profiles.map((p,i)=>`  ${i+1}.  ${p}`),
      "", "View wallets with wallet-cli --profile NAME wallet list"].join("\n") : "No profiles yet. Run wallet-cli profile add NAME to name the original identity.";
  }
  if(stage==="profile_show" || stage==="profile_added"){
    return [`Profile ${f.name} · ${f.source}`, `Data directory ${f.data_home}`, `Config directory ${f.config_home}`,
      f.key_id ? `Agent fingerprint ${f.key_id}` : `Not initialized · wallet-cli --profile ${f.name} agent init`].join("\n");
  }
  if(stage==="agent_session" || stage==="agent_unlocked" || stage==="agent_locked"){
    if(f.locked) return "Agent identity locked";
    if(f.lifetime==="until_locked_or_exit")return `Agent identity unlocked · Active until you lock it or the signer exits · Lock with wallet-cli${f.profile ? " --profile "+f.profile : ""} agent lock`;
    if(typeof f.expires_at==="number")return `Agent identity unlocked · Legacy session expires ${new Date(f.expires_at).toLocaleString("en-US", {timeZoneName:"short"})}`;
  }
  if(stage==="agent_identity")return `Agent public key ${f.public_key}\nFingerprint ${f.key_id}`;
  if(stage==="node_status") return ["Local node",field("Instance",f.state),field("Identity",f.identity_ready?"Ready":"Not ready"),
    field("Development mode",f.development_mode?"On":"Off")].join("\n");
  if(stage==="chain_checked")return "RPC verified · "+network(f.chain_id);
  if(stage==="binding_proof" && f.application_id){
    return [f.state==="PROVED"?"Agent proof accepted":`Agent proof · ${f.state}`,field("Application",f.application_id),
      field("Proof expires",localTime(f.proof_expires_at)),"Manifest hash","  "+f.manifest_hash].join("\n");
  }
  if(stage==="wallet_list" && Array.isArray(f.wallets)){
    if(!f.wallets.length) return "No wallets are visible to this Agent.";
    return f.wallets.filter(record).map(w=>{
      const lines=walletLines(w);
      if(Array.isArray(w.chains))for(const c of w.chains.filter(record))lines.push(field("Network",network(c.chain_id)));
      if(Array.isArray(w.actions))lines.push(field("Permissions",w.actions.length+" · Use --json for the full list"));
      return lines.join("\n");
    }).join("\n\n");
  }
  if(stage==="address_derived" || stage==="address_list"){
    const rows=Array.isArray(f.addresses)?f.addresses.filter(record):[f];
    const lines=[`Wallet ${f.wallet_id} · ${network(f.chain_id)}`];
    if(!rows.length)lines.push("  No matching addresses.");
    for(const a of rows)lines.push("","  Address     "+a.address,"  Address ID  "+a.address_id);
    if(f.next_after)lines.push("Next page · --after "+f.next_after);
    return lines.join("\n");
  }
  if(stage==="balance"){
    const unit=symbol(f.chain_id,f.token);
    const lines=[`Balance · ${network(f.chain_id)}`,field("Address",f.address)];
    if(f.token)lines.push(field("Token contract",f.token));
    lines.push(field("Balance",amount(f.balance,unit==="ETH"?18:unit==="USDC"?6:undefined,unit)),field("Block",f.block_number));
    return lines.join("\n");
  }
  if(stage==="gas_market" || stage==="gas_estimate"){
    const gwei=(n:unknown)=>amount(String(n),9,"gwei");
    const lines=[`Gas · ${network(f.chain_id)} · Block ${f.reference_block}`,field("Base fee",gwei(f.base_fee_per_gas_wei)),
      field("Fee cap",gwei(f.max_fee_per_gas_wei)),field("Priority fee cap",gwei(f.max_priority_fee_per_gas_wei))];
    if(record(f.fee_quote))lines.push(field("Gas limit",f.gas_limit),field("Estimated fee",f.fee_quote.total_fee+" wei"),
      field("Native outlay",f.fee_quote.native_outlay+" wei"));
    return lines.join("\n");
  }
  if(stage==="wallet_show" && record(f.wallet) && record(f.wallet.leases)){
    const w=f.wallet, lines=walletLines(w);
    lines.push("","Node status");
    for(const [side,l] of Object.entries(f.wallet.leases))if(record(l)){
      lines.push(`  ${side==="local"?"A":"B"}  Instance ${l.instance_state} · ${w.mode==="local_hd"?"Wallet":"Wallet share"} ${l.wallet_state==="UNKNOWN"?"unverified":l.wallet_state}`);
      if(l.instance_lifetime==="until_sealed_or_exit")lines.push("     Instance remains unsealed until sealed or stopped.");
      if(typeof l.wallet_expires_at_ms==="number")lines.push("     Wallet unlock expires "+localTime(l.wallet_expires_at_ms));
      if(typeof l.last_verified_at_ms==="number")lines.push("     Last verified "+localTime(l.last_verified_at_ms));
    }
    if (Array.isArray(w.chains)) for (const chain of w.chains.filter(record)) lines.push(...policyLines(chain));
    return lines.join("\n");
  }
  if(stage==="quota" && Array.isArray(f.chains)){
    const lines=[`Wallet ${f.wallet_id} · Remaining quota`];
    for(const c of f.chains.filter(record)){
      const units=Array.isArray(f.asset_units) ? f.asset_units.filter(record).find(u=>u.chain_id===c.chain_id) : undefined;
      const native=record(units?.native_unit) ? units.native_unit.decimals : undefined;
      const window=record(c.fee_policy)?c.fee_policy.window:undefined;
      lines.push("",network(c.chain_id)+(window==="rolling_24h"?" · Rolling 24 hours":window==="utc_day"?" · UTC day":""),
        `  Available transaction slots ${c.outstanding_slots_remaining}${c.outstanding_slots_limit===undefined?" (limit unavailable)":"/"+c.outstanding_slots_limit}`);
      if(c.transactions_remaining!==undefined)lines.push(field("Transactions left",c.transactions_remaining));
      if(c.rate_remaining!==undefined)lines.push(field("Rate slots left",c.rate_remaining));
      lines.push(field("Native quota",amount(c.native_remaining,native,symbol(c.chain_id))));
      if(c.gas_remaining!==undefined)lines.push(field("Gas budget",amount(c.gas_remaining,native,symbol(c.chain_id))));
      if(record(c.tokens_remaining))for(const [token,amount] of Object.entries(c.tokens_remaining)){
        const meta=Array.isArray(units?.tokens) ? units.tokens.filter(record).find(t=>String(t.contract).toLowerCase()===token.toLowerCase()) : undefined;
        lines.push(field("Token quota",formatBalance(amount,meta,c.chain_id,token)),"    "+token);
      }
    }
    return lines.join("\n");
  }
  if(record(f.intent)&&record(f.transaction)){
    const i=f.intent,t=f.transaction;
    const lines=[`Payment ${f.request_id} · ${describe(f.state)} · Chain ${t.chain_id} · Nonce ${f.nonce}`];
    if(f.replacement)lines.push(`Replacement · ${f.replacement} for ${f.source_request_id}`);
    if(i.kind==="contract")lines.push("Trusted contract call · Only the outer transaction is covered by policy.");
    lines.push(`From ${t.from}`,`To ${i.recipient}`,
      `Asset ${i.token ?? "native asset"} · Amount ${amount(i.amount_base_units,i.decimals,symbol(t.chain_id,i.token))}`);
    if(i.kind==="contract")lines.push("Calldata "+t.calldata);
    lines.push(`Gas limit ${t.gas_limit} · Max fee ${t.max_fee_per_gas_wei} wei/gas · Priority cap ${t.max_priority_fee_per_gas_wei} wei/gas`);
    if(record(f.fee_quote))lines.push(`Estimated fee ${f.fee_quote.total_fee} wei`);
    if(f.deadline)lines.push("Plan deadline "+f.deadline);
    if(record(f.view))lines.push(...settlementLines(f.view));
    return [...lines,`Plan hash ${f.plan_hash}`].join("\n");
  }
  const t=record(f.transaction)?f.transaction:record(f.view)?f.view:f;
  if(t.request_id && t.state){
    const lines=[`Payment ${t.request_id} · ${describe(t.state)}`];
    if(t.from)lines.push(`From ${t.from}`);
    const broadcast = record(f.observation) ? f.observation.outcome : t.client_broadcast;
    if(broadcast)lines.push(`Broadcast ${describe(broadcast)}`);
    if(record(f.quota_observation)){
      const q=f.quota_observation;
      lines.push(q.state==="VERIFIED" ? `Available transaction slots ${q.outstanding_slots_remaining}${q.outstanding_slots_limit===undefined?" (limit unavailable)":"/"+q.outstanding_slots_limit}` : "Available transaction slots unverified");
      if(q.as_of)lines.push(`Quota verified at ${q.as_of}`);
    }
    if(t.transaction_hash)lines.push(`Transaction hash ${t.transaction_hash}`);
    lines.push(...settlementLines(t));
    if(record(f.agent_rpc_observation))lines.push(`Agent RPC receipt ${describe(f.agent_rpc_observation.state)}`,
      field("Receipt block",f.agent_rpc_observation.receipt_block),field("Latest block",f.agent_rpc_observation.latest_block),
      field("Finalized block",f.agent_rpc_observation.finalized_block));
    if(record(f.agent_rpc_observation) && f.agent_rpc_observation.observed_at)lines.push(`Agent checked the receipt at ${f.agent_rpc_observation.observed_at}`);
    if(record(f.agent_rpc_observation) && f.agent_rpc_observation.token_transfer_observed===true)lines.push("Agent verified the token, sender, recipient and amount in the receipt.");
    const reliable=t.recovery_required!==true && t.execution_status!=="RECOVERY_REQUIRED";
    if(reliable && t.actual_fee_wei!==undefined)lines.push(`Actual fee ${t.actual_fee_wei} wei`);
    if(reliable && t.token_transfer_proven===true)lines.push("Wallet verified the token transfer event.");
    if(t.chain_state)lines.push(`Wallet chain status ${describe(t.chain_state)} · Quota ${describe(t.quota_state)}`);
    if(t.finality_rule)lines.push(`Wallet settlement rule ${t.finality_rule}`);
    if(reliable && t.reserved_fee_wei && t.actual_fee_wei && /^\d+$/.test(String(t.reserved_fee_wei)) && /^\d+$/.test(String(t.actual_fee_wei))) {
      const released=BigInt(String(t.reserved_fee_wei))-BigInt(String(t.actual_fee_wei));
      if(released>=0n)lines.push(`Unused fee reserve released ${released} wei`);
    }
    if(t.policy_mpc_signing_ms!==undefined)lines.push(`MPC signing on B ${t.policy_mpc_signing_ms} ms`);
    if(t.confirmation_to_payload_ms!==undefined)lines.push(`Confirmation to payload ${t.confirmation_to_payload_ms} ms · Local MPC signing ${t.local_mpc_signing_ms===undefined?"timing unverified":String(t.local_mpc_signing_ms)+" ms"}`);
    if(t.blocked_reason)lines.push(`Blocked by ${describe(t.blocked_reason)}`);
    if(typeof t.next_action==="string")lines.push(nextStep(t.next_action));
    if(t.trace)lines.push(`Trace ${t.trace}`);
    return lines.join("\n");
  }
}
