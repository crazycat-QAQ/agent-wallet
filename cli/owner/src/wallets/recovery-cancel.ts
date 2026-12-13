import { readFileSync } from "node:fs";
import { Transaction } from "../ethers.js";
import type { Vault } from "../state/vault.js";
import { readNode, token, type Registration } from "../nodes/registry.js";
import { reserve, acknowledge } from "../nodes/sequence.js";
import { post } from "../nodes/transport.js";
import { binary } from "../protocol/binding.js";
import { hash, signCommand } from "../protocol/wire.js";
import { chained, check, loadRecovery, operation, peerBody, peerDomain, releaseRejectedExpiry, type Recovery } from "./recovery-pair.js";
import { currentConfig, readPeer, replacement } from "./recovery-replace.js";
import { hexBytes } from "./recovery-catalog.js";

type Fees={MaxGasLimit:string;MaxFeePerGas:string;MaxPriorityFeePerGas:string};
type Group={Chain:string;Sender:string;Nonce:number;Fees:Fees};
type RiskGroup={chain_id:string;sender:string;nonce:number;at_risk:boolean;versions:{request_id:string}[]};
type Plan={Contract?:string;Quote?:{l1_data_fee:string;operator_fee:string;fee_contract:string;chain_id:string;nonce:string;gas_limit:string;max_fee_per_gas:string;max_priority_fee_per_gas:string};Parent:string;Binding:{Wallet:{InstanceID:string;WalletID:string};KeyRef:string;Selection:{Chain:{Namespace:string;Reference:string}}};Sender:string;Nonce:number;Fees:Fees};
type Batch={ID:string;Wallet:string;Recovery:string;Local:string;Policy:string;Environment:string;KeyRef:string;Config:number[];Expiry:number;
  TotalGas:string;RecipientPublic:number[];RecipientVersion:number;Plans:Plan[]};
type Saved={batch:Batch;digest:string;intent:string;review:unknown};
const bytes=(x:unknown)=>Buffer.from(JSON.stringify(x));
const uint=(x:unknown)=>typeof x==="string" && /^(0|[1-9][0-9]{0,77})$/.test(x) && BigInt(x)<(1n<<256n);
const sameAddress=(a:string,b:string)=>/^0x[0-9a-fA-F]{40}$/.test(a)&&a.toLowerCase()===b.toLowerCase();
function groups(file:string):Group[]{
  const parsed:Group[]=JSON.parse(readFileSync(file,"utf8"));
  check(Array.isArray(parsed)&&parsed.length>=1&&parsed.length<=16,"INVALID_CANCEL_GROUPS");
  const seen=new Set<string>();
  for(const g of parsed){
    check(uint(g.Chain)&&sameAddress(g.Sender,g.Sender)&&Number.isSafeInteger(g.Nonce)&&g.Nonce>=0&&
      uint(g.Fees?.MaxGasLimit)&&BigInt(g.Fees.MaxGasLimit)>=21000n&&uint(g.Fees.MaxFeePerGas)&&uint(g.Fees.MaxPriorityFeePerGas)&&
      BigInt(g.Fees.MaxFeePerGas)>0n && BigInt(g.Fees.MaxPriorityFeePerGas)<=BigInt(g.Fees.MaxFeePerGas),"INVALID_CANCEL_GROUP");
    const key=[g.Chain,g.Sender.toLowerCase(),g.Nonce].join("/");check(!seen.has(key),"DUPLICATE_CANCEL_GROUP");seen.add(key);
  }
  return parsed;
}
async function rpc(url:URL,method:string,params:unknown[]){
  const res=await fetch(url,{method:"POST",redirect:"error",headers:{"content-type":"application/json"},
    body:JSON.stringify({id:1,jsonrpc:"2.0",method,params}),signal:AbortSignal.timeout(15000)});
  const json=await res.json() as {id:number;jsonrpc:string;error?:unknown;result?:unknown};
  check(res.ok&&json.jsonrpc==="2.0"&&json.id===1&&!json.error&&Object.hasOwn(json,"result"),"CHAIN_RPC_UNAVAILABLE");return json.result;
}
export function verifyRaw(raw:string,expected:string,p:Plan){
  const tx=Transaction.from(raw);
  check(tx.isSigned()&&tx.type===2&&tx.hash===expected&&tx.serialized===raw&&tx.from&&tx.to&&sameAddress(p.Sender,tx.from)&&sameAddress(p.Sender,tx.to)&&
    tx.chainId===BigInt(p.Binding.Selection.Chain.Reference)&&tx.nonce===p.Nonce&&tx.value===0n&&tx.data==="0x"&&tx.accessList?.length===0&&
    tx.gasLimit===BigInt(p.Fees.MaxGasLimit)&&tx.maxFeePerGas===BigInt(p.Fees.MaxFeePerGas)&&tx.maxPriorityFeePerGas===BigInt(p.Fees.MaxPriorityFeePerGas),"CANCEL_SIGNED_TRANSACTION_MISMATCH");
}
export async function recoveryRisks(v:Vault,b:Registration,r:Recovery){
  const res=await readPeer(v,b,r.wallet,r.freeze.Pair,r.freeze.BindingVersion,"mpc.recovery.risks",Buffer.from(r.id));
  const view=JSON.parse(binary(res.payload,512*1024).toString()) as {wallet_id:string;recovery_id:string;ledger_version:number;groups:RiskGroup[]};
  check(res.state==="RECOVERY_RISKS" && res.hash===r.id && view.wallet_id===r.wallet && view.recovery_id===r.id &&
    view.ledger_version===res.version && Array.isArray(view.groups) && view.groups.every(g=>typeof g.at_risk==="boolean"));
  return view;
}
export async function recoveryCancel(v:Vault,cmd:string,wallet:string,o:Record<string,string>){
  const r=loadRecovery(v,wallet,o.recovery),a=readNode(v,r.local),b=readNode(v,r.policy);
  if(cmd==="risks")return recoveryRisks(v,b,r);
  const g=replacement(v,r),cfg=currentConfig(v,r),id=token(o.batch),slot="recovery-cancel/"+r.id+"/"+id;
  let saved=v.get<Saved>(slot);
  if(cmd==="cancel-plan"){
    const selected=groups(o.spec),budget=o["gas-budget-wei"],ttl=Number(o.seconds??240);
    check(uint(budget)&&Number.isInteger(ttl)&&ttl>=1&&ttl<=300,"INVALID_CANCEL_BUDGET");
    const intent=JSON.stringify([selected,budget,ttl]);
    if(saved){check(saved.intent===intent,"CANCEL_BATCH_CONFLICT");return saved.review;}
    const view=await recoveryRisks(v,b,r);
    if(!view.groups.some(g=>g.at_risk))return {state:"NO_OUTSTANDING_RISK",recovery_id:r.id,ledger_version:view.ledger_version};
    const expires=Date.now()+ttl*1000,quote={Groups:selected,RecipientPublic:[...Buffer.from(a.pin.recipient_public_key,"base64")],RecipientVersion:a.pin.recipient_version,
      ID:id,Recovery:r.id,TotalGas:budget,Expiry:expires};
    const res=await readPeer(v,b,wallet,g.pair,g.version,"mpc.recovery.cancel.prepare",bytes(quote));
    const raw=binary(res.payload,128*1024),batch=JSON.parse(raw.toString()) as Batch,digest=hash("agent-wallet/recovery/cancellation-batch/v1\0",raw).toString("hex");
    check(bytes(batch).equals(raw)&&res.hash===id&&res.state==="CANCELLATIONS_PREPARED"&&batch.ID===id&&batch.Wallet===wallet&&batch.Recovery===r.id&&
      batch.Environment===a.pin.environment&&batch.Local===a.pin.instance_id&&batch.Policy===b.pin.instance_id&&batch.KeyRef===r.freeze.KeyRef&&hexBytes(batch.Config,32)===cfg&&
      batch.TotalGas===budget&&batch.Expiry===expires&&batch.RecipientVersion===a.pin.recipient_version&&Buffer.from(batch.RecipientPublic).equals(Buffer.from(a.pin.recipient_public_key,"base64"))&&batch.Plans.length===selected.length);
    const left=[...selected];let total=0n;
    const plans=batch.Plans.map(p=>{
      const chain=p.Binding.Selection.Chain.Reference,i=left.findIndex(g=>g.Chain===chain&&sameAddress(p.Sender,g.Sender)&&g.Nonce===p.Nonce);
      check(i>=0&&p.Binding.Selection.Chain.Namespace==="eip155"&&p.Binding.Wallet.WalletID===wallet&&p.Binding.Wallet.InstanceID===a.pin.instance_id&&p.Binding.KeyRef===r.freeze.KeyRef);
      const [ask]=left.splice(i,1);check(p.Fees.MaxGasLimit===ask.Fees.MaxGasLimit&&p.Fees.MaxFeePerGas===ask.Fees.MaxFeePerGas&&p.Fees.MaxPriorityFeePerGas===ask.Fees.MaxPriorityFeePerGas);
      check(view.groups.some(g=>g.at_risk&&g.chain_id===chain&&sameAddress(p.Sender,g.sender)&&g.nonce===p.Nonce&&g.versions.some(x=>x.request_id===p.Parent)));
      let fee=BigInt(p.Fees.MaxGasLimit)*BigInt(p.Fees.MaxFeePerGas);
      if(p.Contract==="additive-rollup/estimate/v1"){
        const q=p.Quote;check(q && q.fee_contract===p.Contract && q.chain_id===chain && q.nonce===String(p.Nonce) && q.gas_limit===ask.Fees.MaxGasLimit &&
          q.max_fee_per_gas===ask.Fees.MaxFeePerGas && q.max_priority_fee_per_gas===ask.Fees.MaxPriorityFeePerGas && uint(q.l1_data_fee)&&uint(q.operator_fee),"INVALID_RECOVERY_FEE_QUOTE");
        fee+=BigInt(q.l1_data_fee)+BigInt(q.operator_fee);
      }
      total+=fee;
      return {parent:p.Parent,chain,from:p.Sender,to:p.Sender,nonce:p.Nonce,value_wei:"0",data:"0x",fees:p.Fees,fee_quote:p.Quote,reserved_wei:String(fee)};
    });
    check(total<=BigInt(budget),"CANCEL_BUDGET_EXCEEDED");
    const review={state:res.state,batch:id,plan_hash:digest,plans,total_max_fee_wei:String(total),gas_budget_wei:budget,expires_at:expires};
    v.transaction(()=>{check(!v.get(slot),"CONCURRENT_CANCEL_PLAN");v.set(slot,{batch,intent,digest,review});});return review;
  }
  check(saved,"CANCEL_PLAN_REQUIRED");const {batch,digest}=saved;
  const requests=batch.Plans.map((_,i)=>"cancel-"+digest+"-"+i);
  if(cmd==="cancel-confirm"){
    check(o["plan-hash"]===digest,"CANCEL_APPROVAL_HASH_REQUIRED");
    const completed=v.get<string[]>(slot+"/requests");if(completed)return {state:"CANCELLATIONS_CONFIRMED",requests:completed};
    const scope=b.pin.environment+"/"+b.pin.instance_id,intent=slot+"/reserve",raw=bytes(batch);
    let signed=v.get<{proof:string;receipts:string[]}>(slot+"/reserved");
    if(!signed){
      const pending=reserve(v,scope,intent,(sequence,previous)=>{
        const issued=Date.now();check(issued<batch.Expiry,"CANCEL_APPROVAL_EXPIRED");
        return {body:raw.toString("base64"),...signCommand(v.identity,{env:b.pin.environment,instance:b.pin.instance_id,wallet,operation:id,
          type:"recovery.cancel.confirm.v1",digest:Buffer.from(digest,"hex"),issued,expires:batch.Expiry,sequence,previous:Buffer.from(previous,"hex")},true)};
      });
      const out=await post(b,"/v1/admin/recovery/cancellations:confirm",{batch,proof:pending.proof}).catch(async err=>{
        if(await releaseRejectedExpiry(v,b,pending,err))throw Error("CANCEL_APPROVAL_EXPIRED");
        throw err;
      });
      const receipts=JSON.parse(binary(out.payload,512*1024).toString()) as string[];
      check(out.state==="CANCELLATIONS_RESERVED"&&out.hash===id&&receipts.length===requests.length&&receipts.every(s=>binary(s,128*1024).length>0));
      signed={proof:pending.proof,receipts};const accepted=signed;acknowledge(v,scope,pending,()=>v.set(slot+"/reserved",accepted));
    }
    const out=await post(a,"/v1/admin/recovery/cancellations:confirm",{batch,proof:signed.proof,receipts:signed.receipts});
    check(out.state==="CANCELLATIONS_CONFIRMED"&&out.hash===id&&JSON.stringify(JSON.parse(binary(out.payload,8192).toString()))===JSON.stringify(requests));
    v.set(slot+"/requests",requests);return {state:out.state,requests};
  }
  const index=Number(o.index);check(o.index!==undefined&&Number.isSafeInteger(index)&&index>=0&&index<requests.length&&v.get(slot+"/requests"),"CONFIRMED_CANCEL_REQUEST_REQUIRED");
  const request=requests[index],q={Recovery:r.id,Request:request},plan=batch.Plans[index];
  if(cmd==="cancel-reconcile"){
    const out=await readPeer(v,b,wallet,g.pair,g.version,"mpc.recovery.cancel.reconcile",bytes(q));
    return {state:out.state,request,winner:out.hash,ledger_version:out.version,settlement:out.payload?JSON.parse(binary(out.payload,65536).toString()):undefined};
  }
  const url=new URL(o.rpc);check(!url.username&&!url.password&&!url.hash&&(url.protocol==="https:"||url.protocol==="http:"&&["localhost","127.0.0.1","[::1]"].includes(url.hostname)),"INVALID_CHAIN_RPC");
  const result=await readPeer(v,a,wallet,g.pair,g.version,"mpc.recovery.cancel.payload",bytes(q));
  if(result.state!=="SIGNED"){check(result.hash===request);return {state:result.state,request};}
  const signed=JSON.parse(binary(result.payload,64*1024).toString());
  check(signed.tx_hash===result.hash);verifyRaw(signed.raw_tx,signed.tx_hash,plan);
  check(BigInt(String(await rpc(url,"eth_chainId",[])))===BigInt(plan.Binding.Selection.Chain.Reference),"RPC_CHAIN_MISMATCH");
  const hashSeen=async()=>{const seen=await rpc(url,"eth_getTransactionByHash",[signed.tx_hash]) as {hash?:string}|null;return seen?.hash===signed.tx_hash;};
  let known:boolean;
  try{known=await hashSeen();}catch{return {state:"RESULT_UNKNOWN",request,transaction_hash:signed.tx_hash};}
  if(!known){
    try{const sent=v.transaction(()=>{v.assertCurrentSigner();return rpc(url,"eth_sendRawTransaction",[signed.raw_tx]);});known=(await sent)===signed.tx_hash;}catch{}
    if(!known)try{known=await hashSeen();}catch{}
  }
  const outcome=known?"SUBMITTED":"TIMED_OUT",report=operation(request,outcome),action="mpc.recovery.cancel.report";
  const raw=peerBody(a,g.pair,report,action,wallet,g.version,bytes({...q,Outcome:outcome,Expected:signed.tx_hash}));
  await chained(v,a,report,"/v1/admin/peer-control",raw,peerDomain,action+".v1",out=>check(out.state==="BROADCAST_REPORTED"&&out.hash===signed.tx_hash),wallet);
  return {state:known?"SUBMITTED":"RESULT_UNKNOWN",request,transaction_hash:signed.tx_hash};
}
