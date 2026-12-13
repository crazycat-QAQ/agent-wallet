import {createPublicKey,randomUUID,verify} from "node:crypto";
import {keyId,type Vault} from "../state/vault.js";
import {token,readNode,type Registration} from "../nodes/registry.js";
import {post} from "../nodes/transport.js";
import {binary,map} from "../protocol/binding.js";
import {fields,encode,hash,signCommand,zero} from "../protocol/wire.js";
import {activeTask} from "./tasks.js";

const domain="agent-wallet/peer-control/v1",audit="agent-wallet/audit-event/v1";
function check(value:unknown):asserts value{if(!value)throw Error("INVALID_DELIVERY_EVIDENCE");}
function sourceKey(n:Registration){return ["audit-key",n.pin.environment,n.pin.instance_id,n.fingerprint??n.pin.device_id].join("/");}
function event(v:Vault,item:{encoded:string;audit_key:string;destination:string},nodes:Registration[],target:Registration,wallet:string){
  const signed=map(binary(item.encoded,8192)),body=signed.get(1),signature=signed.get(2),e=map(body),key=binary(item.audit_key,32);
  const origin=nodes.find(n=>n.pin.instance_id===e.get(4)&&n.pin.role===e.get(6));
  check(origin && e.size===17 && e.get(1)===audit && e.get(2)===1 && e.get(3)===target.pin.environment &&
    e.get(5)===wallet && key.length===32 && e.get(15).equals(keyId(key)) && e.get(16)===1 && token(e.get(7)));
  if(v.get(sourceKey(origin))!==key.toString("hex"))throw Error("SOURCE_AUDIT_KEY_UNCONFIRMED");
  const dest=origin.pin.instance_id===target.pin.instance_id?origin.pin.role+"-events":"peer-audit";
  check(item.destination===dest);
  const pub=createPublicKey({format:"der",type:"spki",key:Buffer.concat([Buffer.from("302a300506032b6570032100","hex"),key])});
  check(verify(null,hash(audit+"\0",body),pub,signature));
  return {source:e.get(4) as string,created_at:e.get(17) as string,event_id:e.get(7) as string,sequence:String(e.get(8)),kind:e.get(11),subject:e.get(12),encoded:item.encoded};
}
export async function notifications(v:Vault,wallet:string,o:Record<string,string>){
  const t=activeTask(v,token(o.task));check(t.wallet===token(wallet));
  const nodes=t.aliases.map(a=>readNode(v,a)),version=map(binary(t.binding.wire,8192)).get(14);
  const prefix="notifications/"+nodes[0].pin.environment+"/"+wallet+"/"+t.pair.id+"/";
  if(o.event){
    const n=readNode(v,token(o.node));check(nodes.some(node=>node.pin.instance_id===n.pin.instance_id));
    const saved=v.get(prefix+"event/"+n.pin.instance_id+"/"+token(o.event));if(!saved)throw Error("UNKNOWN_DELIVERED_EVENT");return saved;
  }
  const pages=await Promise.all(nodes.map(async(n,i)=>{
    const slot=prefix+n.pin.instance_id,cursor=v.get<string>(slot)??"",id=randomUUID(),now=Date.now();
    const raw=encode(fields(domain,1,"mpc.audit.delivery.list",n.pin.environment,n.pin.instance_id,t.pair.id,id,wallet,version,"",Buffer.from(cursor),Buffer.alloc(0)));
    try{
      const {proof}=signCommand(v.identity,{env:n.pin.environment,instance:n.pin.instance_id,wallet,operation:id,type:"mpc.audit.delivery.list.v1",digest:hash(domain+"\0",raw),sequence:1,previous:zero,issued:now,expires:now+60000});
      const resp=await post(n,"/v1/admin/peer-control",{body:raw.toString("base64"),proof});
      check(resp.state==="DELIVERED_PAGE" && resp.hash===id && resp.version===version);
      const page=JSON.parse(binary(resp.payload,512*1024).toString());
      check(page.previous===cursor && Array.isArray(page.items) && page.items.length<=16 &&
        (page.items.length===0?page.next===cursor:/^[1-9][0-9]*\.[a-f0-9]{64}$/.test(page.next)) && /^[a-f0-9]{64}$/.test(page.source_audit_key));
      v.transaction(()=>{const old=v.get(sourceKey(n));check(!old||old===page.source_audit_key);v.set(sourceKey(n),page.source_audit_key);});
      return {alias:t.aliases[i],n,slot,cursor,page};
    }catch(e){return {alias:t.aliases[i],reason:e instanceof Error?e.message:"TRANSPORT_ERROR"};}
  }));
  const results=pages.map(p=>{
    if(!p.page)return {alias:p.alias,state:"UNCONFIRMED",reason:p.reason};
    try{
      const items=p.page.items.map((i:Parameters<typeof event>[1])=>event(v,i,nodes,p.n!,wallet));
      return v.transaction(()=>{
        if((v.get<string>(p.slot!)??"")!==p.cursor)throw Error("PAGE_ALREADY_ADVANCED");
        const fresh=[];
        for(const item of items){
          const k=prefix+"event/"+item.source+"/"+item.event_id,old=v.get<typeof item>(k);
          check(!old||old.encoded===item.encoded);if(!old){v.set(k,item);fresh.push(item);}
        }
        v.set("notification-read/"+p.alias+"/"+wallet,new Date().toISOString());
        v.set(p.slot!,p.page.next);return {alias:p.alias,state:"VERIFIED",cursor:p.page.next,events:fresh};
      });
    }catch(e){return {alias:p.alias,state:"UNCONFIRMED",reason:e instanceof Error?e.message:"INVALID_PAGE"};}
  });
  return {wallet,task_id:t.id,nodes:results};
}
