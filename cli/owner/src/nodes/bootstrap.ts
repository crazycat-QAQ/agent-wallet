import {randomUUID} from "node:crypto";
import {Vault,publicKey} from "../state/vault.js";
import {fields,encode,hash,signCommand,zero} from "../protocol/wire.js";
import {binary,map} from "../protocol/binding.js";
import {token} from "./registry.js";

export type InitRequest = {instance_id:string;environment:string;node_role:string;operation_id:string;owner_public_key:string;authorization:string};
export function bootstrap(v:Vault,alias:string,options:Record<string,string>,renew=false):InitRequest {
  token(alias);
  const instance=token(options.instance),env=token(options.environment),role=options.role;
  if (!["policy","local","backup"].includes(role) || env.length>64) throw Error("INVALID_TARGET");
  return v.transaction(()=>{
    const scope=env+"/"+instance;
    const existing=v.get<InitRequest>("bootstrap/"+alias);
    if(existing) {
      if(existing.environment!==env || existing.instance_id!==instance || existing.node_role!==role) throw Error("BOOTSTRAP_CONFLICT");
      if(!renew)return existing;
      const head=v.get<{sequence:number;hash:string;pending?:unknown}>("head/"+scope);
      const message=map(binary(existing.authorization,8192)).get(1);
      if(v.get("registration/"+alias) || v.get("backup-server/"+alias) || !head || head.sequence!==1 || head.pending ||
        head.hash!==hash("agent-wallet/owner-command/v1",encode(message)).toString("hex"))throw Error("NODE_ALREADY_ENROLLED");
      if(Date.now()<Number(message.get(7)))return existing;
    }
    if(!existing && v.get("head/"+scope)) throw Error("NODE_ALREADY_ENROLLED");
    const operation=existing?.operation_id ?? randomUUID(),issued=Date.now(),pub=publicKey(v.identity);
    const body=encode(fields(1,instance,operation,role,env,pub,1));
    const signed=signCommand(v.identity,{env,instance,operation,idempotency:"initialize-identity-v1",
      type:"instance.initialize.v1",digest:hash("agent-wallet/instance-init-intent/v1",body),
      issued,expires:issued+300000,sequence:1,previous:zero});
    const request={instance_id:instance,environment:env,node_role:role,operation_id:operation,
      owner_public_key:pub.toString("hex"),authorization:signed.proof};
    v.set("bootstrap/"+alias,request);
    v.set("head/"+scope,{sequence:1,hash:signed.hash});
    return request;
  });
}


export function initStatus(v:Vault,alias:string) {
  const request=v.get<InitRequest>("bootstrap/"+token(alias));
  if(!request)throw Error("NO_INIT_REQUEST");
  const msg=map(binary(request.authorization,8192)).get(1);
  return {instance_id:request.instance_id,operation_id:request.operation_id,expires_at_ms:Number(msg.get(7))};
}
