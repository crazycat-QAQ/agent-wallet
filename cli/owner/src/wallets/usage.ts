import {randomUUID} from "node:crypto";
import type {Vault} from "../state/vault.js";
import {readNode,token} from "../nodes/registry.js";
import {post} from "../nodes/transport.js";
import {encode,fields,hash,signCommand,zero} from "../protocol/wire.js";
import type {Binding} from "../protocol/binding.js";
import type {Task} from "./tasks.js";

type Target = {alias:string,wallet:string};

function managedWallets(v:Vault) {
  const targets = new Map<string,Target>();
  function add(alias:string,wallet:string) {
    targets.set(alias+"/"+wallet,{alias,wallet});
  }
  for (const slot of v.namesUnder("task/")) {
    const task = v.get<Task>(slot);
    if (task?.aliases?.[1]) add(task.aliases[1],task.wallet);
  }
  for (const slot of v.namesUnder("binding/")) {
    if (slot.split("/").length !== 2) continue;
    const b = v.get<Binding>(slot);
    if (b?.local && b.wallet) add(b.policy ?? b.local,b.wallet);
  }
  for (const alias of v.registeredAliases()) {
    const pin = v.get<{environment:string,instance_id:string,node_role:string}>("bootstrap/"+alias);
    if (!pin || pin.node_role !== "local") continue;
    const prefix = "local-creation/"+pin.environment+"/"+pin.instance_id+"/";
    for (const slot of v.namesUnder(prefix)) add(alias,slot.slice(prefix.length));
  }
  return [...targets.values()];
}

async function readUsage(v:Vault,t:Target,details:boolean,after?:string) {
  const node = readNode(v,t.alias), p = node.pin, id = randomUUID(), now = Date.now();
  const suffix = details ? "usage-detail" : "usage", action = "wallet."+suffix;
  const domain = "agent-wallet/local-management-body/v1";
  const body = fields(domain,1,action,p.environment,p.instance_id,t.wallet,id,"","",0,0,"",Buffer.alloc(33),zero,zero,zero,"");
  if (details) {
    if (after) body.set(18,token(after));
    body.set(19,100);
  }
  const raw = encode(body);
  const {proof} = signCommand(v.identity,{env:p.environment,instance:p.instance_id,wallet:t.wallet,operation:id,
    type:action+".v1",digest:hash(domain+"\0",raw),sequence:1,previous:zero,issued:now,expires:now+60000});
  const out = await post(node,"/v1/admin/wallets/"+t.wallet+":"+suffix,{body:raw.toString("base64"),proof});
  if (out.environment !== p.environment || out.instance_id !== p.instance_id || out.role !== p.role || out.query_id !== id ||
      out.wallet_id !== t.wallet || !Array.isArray(out.chains) || typeof out.as_of !== "string" || !Number.isFinite(Date.parse(out.as_of)) ||
      typeof out.policy_version !== "string" || typeof out.ledger_version !== "string" || details && !Array.isArray(out.entries))
    throw Error("USAGE_RESPONSE_INVALID");
  return out;
}

export async function walletUsage(v:Vault,wallet:string|undefined,o:Record<string,string>) {
  if (!wallet && (o.node || o.after)) throw Error("USAGE");
  if (wallet) token(wallet);
  const targets = wallet && o.node ? [{wallet,alias:token(o.node)}] : managedWallets(v).filter(t=>!wallet || t.wallet===wallet);
  if (wallet && !targets.length) throw Error("UNKNOWN_WALLET");
  const wallets = await Promise.all(targets.map(async t => {
    const key = t.alias+"/"+t.wallet;
    const base = {node:t.alias,wallet_id:t.wallet,last_notification_read_at:v.get<string>("notification-read/"+key) ?? null};
    try {
      const out = await readUsage(v,t,!!wallet,o.after);
      v.set("usage-verified/"+key,out.as_of);
      return {...base,...out,state:"VERIFIED"};
    } catch(e) {
      return {...base,state:"UNCONFIRMED",last_verified_at:v.get<string>("usage-verified/"+key) ?? null,
        reason:e instanceof Error && /^[A-Z_]+$/.test(e.message) ? e.message : "NODE_UNAVAILABLE"};
    }
  }));
  return {wallets};
}
