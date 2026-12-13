import type { Vault } from "../state/vault.js";
export type SignedRequest = {body:string;proof:string;hash:string};
type Pending = SignedRequest & {intent:string};
type Head = {sequence:number;hash:string;pending?:Pending};

// The caller may send only after this transaction commits. Competing commands
// share the same slot until a validated response acknowledges the original.
export function reserve(v:Vault, scope:string,intent:string,sign:(sequence:number,previous:string)=>SignedRequest):Pending {
  return v.transaction(() => {
    v.assertCurrentSigner();
    if(v.get("rotation/active") && !intent.startsWith("rotation/request/"))throw Error("OWNER_ROTATION_PENDING");
    const head=v.get<Head>("head/"+scope);
    if (!head) throw Error("NODE_PROGRESS_REQUIRED");
    if (head.pending) {
      if (head.pending.intent!==intent) throw Error("NODE_COMMAND_PENDING");
      return head.pending;
    }
    const pending={...sign(head.sequence+1,head.hash),intent};
    v.set("head/"+scope,{...head,pending});
    return pending;
  });
}
export function acknowledge(v:Vault,scope:string,pending:Pending,save:()=>void,alreadyRecorded?:()=>boolean) {
  v.transaction(() => {
    const head=v.get<Head>("head/"+scope);
    // A second reader may deliver a later phase after the write slot was freed.
    if (alreadyRecorded?.()) { save(); return; }
    if (head?.hash===pending.hash) return;
    if (!head || head.pending?.hash!==pending.hash) throw Error("NODE_PROGRESS_CONFLICT");
    save();
    v.set("head/"+scope,{sequence:head.sequence+1,hash:pending.hash});
  });
}

// Called only after the node authenticated a fresh status request
// and observed the expired original absent with the Owner chain still at its predecessor.
export function releaseExpired(v:Vault,scope:string,hash:string,sequence:unknown,previous:unknown,save:()=>void,alreadyReleased?:()=>boolean) {
  v.transaction(()=>{
    if (alreadyReleased?.()) return;
    const head=v.get<Head>("head/"+scope);
    if(!head || head.pending?.hash!==hash || String(head.sequence)!==sequence || head.hash!==previous)throw Error("NODE_PROGRESS_CONFLICT");
    save();v.set("head/"+scope,{sequence:head.sequence,hash:head.hash});
  });
}
