type Row = Record<string, unknown>;
function row(v:unknown):v is Row { return !!v && typeof v==="object" && !Array.isArray(v); }
const phases:Record<string,string>={
  WALLET_ACTIVE:"Wallet active",CREATE_COMMITTED:"Key generation committed",KEYGEN_RUNNING:"Generating MPC keys",
  UNCONFIRMED:"Unverified",PENDING:"Waiting for node",AUTHORIZED:"Accepted",VERIFIED:"Verified",
  PROTOCOL_COMPLETED:"MPC key generation complete",WALLET_CONFIRMED:"Wallet binding confirmed",
  PEER_CONFIRMED:"Peer identity confirmed", CREATE_CANDIDATE:"Key generation result pending review",
  CREATE_READY:"Key generation result ready", CREATE_COMMITTING:"Committing key generation result",
  AWAITING_LOCAL_SYNC:"Waiting for A to sync",DRAFT:"Waiting for Agent proof of key ownership",PROVED:"Proof of key ownership received",
};
function phase(v:unknown) {return phases[String(v)] ?? String(v ?? "unverified");}

export function localTime(ms:unknown) {
  const d = new Date(Number(ms));
  return ms != null && Number.isFinite(d.getTime()) ? d.toLocaleString("en-US", {timeZoneName:"short"}) : "unverified";
}

function field(label:string, value:unknown) {
  return "  "+label.padEnd(17)+"  "+String(value ?? "unverified");
}

function details(data: Row, indent=""): string[] {
  const lines:string[]=[];
  for (const [k,v] of Object.entries(data)) {
    if (v===undefined) continue;
    const label=k.replaceAll("_"," ").replace(/^[a-z]/,s=>s.toUpperCase()).replace(/\bid\b/g,"ID");
    if (["authorization","package","sealed_input","proof","payload"].includes(k) && typeof v==="string") {
      lines.push(indent+field(label,"Use --json for the full value"));
      continue;
    }
    if (row(v)) lines.push(indent+"  "+label,...details(v,indent+"  "));
    else if (Array.isArray(v)) {
      lines.push(indent+"  "+label+" ("+v.length+")");
      for (const item of v) {
        if (row(item)) lines.push(...details(item,indent+"  "));
        else lines.push(indent+"    "+String(item));
      }
    } else lines.push(indent+field(label,v));
  }
  return lines;
}

const sessionStates: Record<string, string> = {
  CREATED: "Key generation session created", OPENING: "Connecting to peer", AUTHENTICATED: "Peer identity verified",
  RUNNING: "Generating MPC keys", COMPLETED: "MPC key generation complete", ABORTED: "Key generation session aborted", UNKNOWN: "Session outcome unverified",
};

function taskEventLines(node: Row): string[] {
  if (!Array.isArray(node.binding_events) || !Array.isArray(node.mpc_events)) return [];
  const lines = node.binding_events.filter(row).map(event => `  Binding #${event.cursor}  ${phase(event.phase)}`);
  for (const event of node.mpc_events.filter(row)) {
    const state = String(event.session_state ?? "");
    const label = event.kind === "SESSION_STATE" ? sessionStates[state] ?? state : event.kind;
    const date = typeof event.updated_at === "number" ? new Date(event.updated_at) : undefined;
    const time = date && Number.isFinite(date.getTime()) ? date.toISOString() : "";
    lines.push("  " + [`MPC #${event.cursor}`, label, event.failure, time].filter(Boolean).join("  "));
  }
  return lines.length ? lines : [`  No new events · Binding cursor ${node.binding_cursor} · MPC cursor ${node.mpc_cursor}`];
}

function quantity(value: unknown, decimals: unknown, unit: string): string {
  if (typeof value !== "string" || !/^\d+$/.test(value)) return "unverified";
  if (typeof decimals !== "number" || !Number.isInteger(decimals) || decimals < 0 || decimals > 255) return value + " base units";
  if (decimals === 0) return value + " " + unit;
  const digits = value.padStart(decimals + 1, "0");
  const fraction = digits.slice(-decimals).replace(/0+$/, "");
  return digits.slice(0, -decimals) + (fraction ? "." + fraction : "") + " " + unit;
}

function assetUnit(chain: unknown, asset: unknown): string {
  if (asset === "native" || asset === "gas") return ["1", "11155111", "8453", "84532"].includes(String(chain)) ? "ETH" : "native asset";
  if (chain === "11155111" && String(asset).toLowerCase() === "0x1c7d4b196cb0c7b01d743fbc6116a902379c7238") return "USDC";
  return "Token";
}

function policySummary(v:Row, policy:Row, rules:Row) {
  const window=rules.window==="rolling_24h" ? "rolling 24 hours" : "UTC day";
  const lines=[`Policy v${v.policy_version} compiled · Not installed by this command`,
    field("Wallet",v.wallet_id),field("Node",v.local_instance_id ?? v.instance_id),
    ...(v.local_instance_id ? [field("Policy origin",v.instance_id)] : []),
    field("Agent",policy.agentID),
    ...(policy.agentPublicKey ? [field("Agent public key",policy.agentPublicKey)] : []),
    ...(policy.agentStatus ? [field("Agent status",policy.agentStatus)] : []),
    field("Valid from",localTime(policy.notBefore)),field("Expires",localTime(policy.expiresAt)),
    field("Transactions",`${rules.count} per ${window}`),field("Count reverted",rules.countReverted?"Yes":"No")];
  if(Array.isArray(rules.rate)) lines.push(field("Rate limit",`${rules.rate[1]} per ${rules.rate[0]} seconds`));
  if(Array.isArray(policy.scopes)) {
    lines.push(field("Agent actions",policy.scopes.length));
    for (const scope of policy.scopes) lines.push("    "+scope);
  }
  if(Array.isArray(rules.chains)) for(const c of rules.chains.filter(row)){
    lines.push("",`Chain ${c.chainID}`,field("Concurrent slots",c.outstanding),field("Variants",c.variants));
    function limits(label:string, amounts:unknown, metadata:unknown, asset:unknown) {
      if(!Array.isArray(amounts) || !Array.isArray(metadata)) return;
      const fmt=(n:unknown)=>quantity(n,Number(metadata[0]),assetUnit(c.chainID,asset));
      lines.push(field(label,fmt(amounts[0])+" per transaction"),field("Window limit",fmt(amounts[1])));
    }
    if (c.allowNative) limits("Native transfers",c.nativeValue,c.nativeMetadata,"native");
    else lines.push(field("Native transfers","Disabled"));
    if(Array.isArray(c.tokens)) for(const t of c.tokens.filter(row)){
      lines.push(field("Token contract",t.contract));
      limits("Token transfers",t.amount,t.metadata,t.contract);
    }
    limits("Gas budget",c.gasBudget,c.nativeMetadata,"gas");
    if(Array.isArray(c.fees)) lines.push(field("Gas limit",c.fees[0]),field("Max fee per gas",quantity(c.fees[1],9,"gwei")),
      field("Max tip per gas",quantity(c.fees[2],9,"gwei")));
    if(c.feeContract) lines.push(field("Fee contract",c.feeContract));
    if(Array.isArray(c.trusted) && c.trusted.length)
      lines.push("  All methods on trusted contracts are allowed. Internal token spending is outside these limits.");
    for(const [label,values] of [["Recipients",c.recipients],["Blocked",c.denied],["Trusted contracts",c.trusted]] as const)
      if(Array.isArray(values)) lines.push(field(label,values.length),...values.map(a=>"    "+a));
  }
  lines.push("","Manifest hash","  "+v.manifest_hash);
  return lines.join("\n");
}

function walletUsageLines(wallet: Row): string[] {
  const heading = `Wallet ${wallet.wallet_id} · Ledger node ${wallet.node}`;
  if (wallet.state !== "VERIFIED") {
    return [[heading, "Unverified", wallet.reason, wallet.last_verified_at && `Last verified ${wallet.last_verified_at}`].filter(Boolean).join(" · ")];
  }
  const lines = [`${heading} · Policy v${wallet.policy_version} · Ledger v${wallet.ledger_version} · Verified at ${wallet.as_of}`];
  if (Array.isArray(wallet.chains)) for (const c of wallet.chains.filter(row)) {
    const window = c.window === "rolling_24h" ? "Rolling 24 hours" : c.window;
    lines.push(`  Chain ${c.chain_id} · ${window}`,`    Transactions remaining ${c.transactions_remaining} · Available transaction slots ${c.outstanding_slots_remaining}/${c.outstanding_slots_limit ?? "unverified"}`);
    if (Array.isArray(c.assets)) for (const asset of c.assets.filter(row)) {
      const label = asset.asset === "gas" ? "Gas budget" : asset.asset === "native" ? "Native transfers" : `Token ${asset.asset}`;
      const format = (value: unknown) => quantity(value, asset.decimals, assetUnit(c.chain_id, asset.asset));
      lines.push(`    ${label}`,`      Available ${format(asset.available)} · Reserved ${format(asset.reserved)} · Used ${format(asset.used)}`,
        `      Per-transaction limit ${format(asset.per_transaction)} · Window limit ${format(asset.per_window)}`);
    }
  }
  if (Array.isArray(wallet.entries)) {
    if (wallet.entries.length === 0) lines.push("  No payments on this page");
    for (const entry of wallet.entries.filter(row)) {
      const amount = quantity(entry.amount, entry.decimals, assetUnit(entry.chain_id, entry.token ?? "native"));
      const agent = entry.agent_id ? `Agent ${entry.agent_id}` : undefined;
      const sender = entry.address ? `From ${entry.address}` : undefined;
      lines.push("  " + [entry.request_id, `Chain ${entry.chain_id}`, agent, sender, amount, entry.token, entry.state, entry.transaction_hash].filter(Boolean).join(" · "));
    }
  }
  if (wallet.next_after) lines.push(`  For the next page, add --after ${wallet.next_after}`);
  return lines;
}

function catalogItem(item:Row): string {
  const source=row(item.source)?item.source:{};
  const endpoint=row(item.endpoint)?item.endpoint:undefined;
  const server=endpoint && row(endpoint.Service)?endpoint.Service.InstanceID:undefined;
  const destination=server ? String(server)+(endpoint?.LocalAlso?" and source node":" only") : "Source node";
  const lines=[`Wallet ${source.Wallet} · ${item.role} backup`,field("Destination",destination),
    "  Package ID","    "+item.package_id];
  if(item.config_id)lines.push("  Configuration ID","    "+item.config_id);
  if(row(item.manifest) && row(item.manifest.LastCheck))lines.push(field("Last check",item.manifest.LastCheck.State));
  return lines.join("\n");
}

function backupStatus(node:Row):string[]|undefined {
  if (!row(node.result)) return;
  const result=node.result;
  const health=row(result.health)?result.health:undefined;
  const receipt=row(result.result)?result.result:undefined;
  const status=health ?? receipt;
  if(!status || (!health && !receipt?.package_hash)) return;
  const lines=[`  ${node.alias}  Backup ${status.state}`];
  if(row(status.locations)) for(const [place,state] of Object.entries(status.locations)) {
    lines.push(field(place==="local"?"Local copy":"Remote copy",state));
    if(place!=="local") lines.push("    Profile "+place);
  }
  if(status.checked_at)lines.push(field("Checked at",typeof status.checked_at==="number"?localTime(status.checked_at):status.checked_at));
  if(status.background_state)lines.push(field("Background check",status.background_state));
  const hash=result.package_hash ?? status.package_hash;
  if(hash) lines.push("  Package hash","    "+hash);
  return lines;
}

export function ownerSummary(value:unknown):string|undefined {
  if(Array.isArray(value) && value.every(item=>row(item) && item.package_id && row(item.source)))
    return value.map(catalogItem).join("\n\n") || "No backup packages.";
  if(!row(value))return;
  if(row(value.source) && row(value.authority) && value.source.package_id && value.authority.package_id)
    return [catalogItem(value.source),catalogItem(value.authority)].join("\n\n");
  if(row(value.policy) && row(value.policy.rules) && value.manifest_hash)
    return policySummary(value,value.policy,value.policy.rules);
  if(row(value.wallet) && value.wallet.wallet_id && value.wallet.version!==undefined) {
    const w=value.wallet;
    const lines=[`Local HD wallet · ${phase(w.state)}`,field("Wallet ID",w.wallet_id),field("Version",w.version),
      field("Lock status",w.unlocked===true?"UNLOCKED":w.unlocked===false?"LOCKED":"unverified")];
    if(w.key_ref) lines.push(field("Key reference",w.key_ref));
    if(w.creation_id) lines.push(field("Creation ID",w.creation_id));
    if(value.operation_id) lines.push(field("Operation",value.operation_id));
    if(row(value.password_check)) lines.push(field("Password check",value.password_check.state),
      ...(value.password_check.reason?[field("Reason",value.password_check.reason)]:[]));
    if(Array.isArray(w.capabilities)) lines.push(field("Capabilities",w.capabilities.length+" · Use --json for full details"));
    return lines.join("\n");
  }
  if(value.state==="BACKUP_REGISTERED") return ["Backup access registered",field("Wallet",value.wallet_id),
    field("Source",value.instance_id),field("Destination",value.server),field("Local copy",value.local_copy?"Required":"No"),
    "Backup profile","  "+value.profile,"Storage and readback are checked when the backup runs."].join("\n");
  if(value.state==="LEASE_ISSUED" || value.state==="UNLOCK_AUTHORIZED") {
    const lines=[value.state==="LEASE_ISSUED"?"Wallet unlock lease issued":"Unlock authorized · Lease pending",
      field("Wallet",value.wallet_id),field("Node",value.instance_id),field("Operation",value.operation_id)];
    if(value.expires_at) lines.push(field("Expires",localTime(value.expires_at)));
    if(value.next_action) lines.push(field("Next step",value.next_action));
    return lines.join("\n");
  }
  if(value.phase && value.operation_id && row(value.result)){
    const {lease_issued,...other}=value.result;
    const lines=[`Operation ${value.operation_id} · ${phase(value.phase)}`,field("Node",value.instance_id),...details(other)];
    if(lease_issued!==undefined) lines.push(field("Unlock lease",lease_issued?"Issued":"Not issued"));
    if(value.next_action) lines.push(field("Next step",value.next_action));
    return lines.join("\n");
  }
  if (value.state==="RECOVERY_KEYS_EXPORTED" || value.state==="RECOVERY_KEYS_CHECKED" || value.state==="RECOVERY_KEYS_IMPORTED") {
    const result=value.state==="RECOVERY_KEYS_EXPORTED" ? "Exported. Store the encrypted file offline and keep the passphrase separate." :
      value.state==="RECOVERY_KEYS_CHECKED" ? "Verified · Missing locally "+value.missing_locally : "Imported "+value.imported;
    const remaining=value.not_in_archive ? " · Local keys missing from archive "+value.not_in_archive : "";
    return ["Recovery keys in archive "+value.count,result+remaining,"SHA-256 "+value.digest].join("\n");
  }
  if (Array.isArray(value.wallets)) return value.wallets.filter(row).flatMap(walletUsageLines).join("\n") || "No registered wallets available for usage queries.";
  if(value.public_key && value.key_id)return `Owner public key ${value.public_key}\nFingerprint ${value.key_id}`;
  if(value.state==="POLICY_INSTALLED" && value.wallet_id && value.policy_version && value.installed_on && value.sync_unverified_on)
    return `Policy v${value.policy_version} for ${value.wallet_id} installed on ${value.installed_on}. Sync on ${value.sync_unverified_on} is unverified.`;
  if(value.state==="POLICY_INSTALLED")return `Policy installed · Receipt received from ${value.node ?? "the authorizing node"}. Check sync status on A.`;
  if(Array.isArray(value.nodes)){
    const lines=[[`Wallet ${value.wallet ?? "—"}`,value.task_id && `Task ${value.task_id}`,value.state==="CREATE_COMMITTED"?"Key generation receipts match on both nodes":phase(value.state ?? "Node progress")].filter(Boolean).join(" · ")];
    const events:Row[]=[];
    for(const n of value.nodes.filter(row)){
      const backup=backupStatus(n);
      if(backup){ lines.push(...backup);continue; }
      const result=row(n.result)?n.result:undefined;
      const details = [n.alias, phase(n.phase ?? n.state ?? result?.phase), n.reason ?? result?.reason];
      if (row(n.backup_catalog)) {
        details.push(n.backup_catalog.state === "SAVED" ? "Backup registered" : "Backup registration unverified");
      }
      lines.push(details.filter(Boolean).join("  "));
      lines.push(...taskEventLines(n));
      if(Array.isArray(n.events))events.push(...n.events.filter(row));
    }
    for(const e of events.sort((a,b)=>String(a.created_at).localeCompare(String(b.created_at))))
      lines.push(`${e.created_at}  ${e.source}  #${e.sequence}  ${e.kind}  ${e.subject}  ${e.event_id}`);
    return lines.join("\n");
  }
  if(value.application_id && value.state) {
    const lines=[`Binding · ${phase(value.state)}`,field("Application",value.application_id)];
    if(value.wallet_id) lines.push(field("Wallet",value.wallet_id));
    if(value.expires_at) lines.push(field("Expires",localTime(value.expires_at)));
    if(value.manifest_hash) lines.push("Manifest hash","  "+value.manifest_hash);
    return lines.join("\n");
  }
  if(value.policy_version && value.state)return `Wallet ${value.wallet ?? value.wallet_id} · Policy v${value.policy_version} · ${phase(value.state)}`;
  return details(value).join("\n") || "No results.";
}
