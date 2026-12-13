import assert from "node:assert/strict";
import * as crypto from "node:crypto";
import {mock} from "node:test";
import {syncBuiltinESMExports} from "node:module";
import {readFileSync,writeFileSync,openSync,closeSync} from "node:fs";
import {importHandover,exportHandover,checkHandover} from "../../owner/dist/state/handover.js";
import {rotateOwner} from "../../owner/dist/state/rotation.js";
import {join} from "node:path";
import {fileURLToPath} from "node:url";
import {spawn} from "node:child_process";
import {Vault} from "../../owner/dist/state/vault.js";
import {target} from "../../owner/dist/nodes/registry.js";
process.umask(0o077);
const root=process.env.XDG_DATA_HOME, f=JSON.parse(readFileSync(process.argv[2]));
const seed=crypto.createPrivateKey({format:"der",type:"pkcs8",key:Buffer.concat([Buffer.from("302e020100300506032b657004220420","hex"),Buffer.alloc(32,43)])});
const crypt=(await import("node:crypto")).default;
mock.method(crypt,"generateKeyPairSync",()=>({privateKey:seed}));syncBuiltinESMExports();
const pass=Buffer.from("test owner password");
const v=new Vault(pass,true);mock.restoreAll();syncBuiltinESMExports();
for(const [i,node] of f.nodes.entries()){
  const alias=i?"B":"A";
  const raw=JSON.stringify({pin:node.pin,endpoint:node.url,ca:readFileSync(node.ca,"utf8")});
  writeFileSync(target(alias),raw);v.set("registration/"+alias,crypto.createHash("sha256").update(raw).digest("hex"));
  const scope=node.pin.environment+"/"+node.pin.instance_id;
  v.set("head/"+scope,{sequence:node.sequence,hash:node.hash});
  v.set("wallet-password/"+scope+"/"+f.wallet,{version:"1",remember:true,value:Buffer.from("test wallet "+alias).toString("base64")});
}
writeFileSync(join(root,"drop-change.mjs"),`import https from "node:https";const real=https.request;https.request=function(o,cb){if(!o.path.endsWith(":change-protector"))return real.call(this,o,cb);return real.call(this,o,res=>{if(res.statusCode!==200)return cb(res);res.resume();res.on("end",()=>process.exit(91))});};`);
async function run(side,command,drop=false){
  const files=[pass,Buffer.from("test wallet "+side),Buffer.from("new wallet "+side)];
  const fds=files.map((value,i)=>{const path=join(root,side+"-"+i);writeFileSync(path,value);return openSync(path,"r")});
  try{
    const args=[...(drop?["--import",join(root,"drop-change.mjs")]:[]),fileURLToPath(new URL("../../owner/dist/main.js",import.meta.url)),
      "wallet",command,f.wallet,"--node",side,"--operation","change-"+side,"--passphrase-fd","3"];
    if(command==="change-password")args.push("--old-password-fd","4","--new-password-fd","5",side==="A"?"--remember":"--once");
    const child=spawn(process.execPath,args,{stdio:["ignore","pipe","pipe",...fds]});
    let out="",err="";child.stdout.on("data",b=>out+=b);child.stderr.on("data",b=>err+=b);
    const code=await new Promise((resolve,reject)=>{child.on("error",reject);child.on("close",resolve)});
    assert.equal(code,drop?91:0,err);if(!drop)return JSON.parse(out);
  }finally{fds.forEach(closeSync)}
}
try{
  const [a]=await Promise.all([run("A","change-password"),run("B","change-password",true)]);
  assert.equal(a.result.current_version,"2");
  const key=(i)=>"wallet-password/"+f.nodes[i].pin.environment+"/"+f.nodes[i].pin.instance_id+"/"+f.wallet;
  assert.equal(Buffer.from(v.get(key(0)).value,"base64").toString(),"new wallet A");
  assert.equal(v.get(key(1)).pending,"change-B");
  // The old machine is stopped after A has a receipt and B lost its reply.
  const encrypted=join(root,"migration.bin"), transportKey=Buffer.from("test-only-migration-passphrase");
  v.saveRecoveryKey(f.nodes[0].pin,f.wallet,"separate-key",Buffer.alloc(32,77));
  assert.equal(exportHandover(v,encrypted,transportKey).state,"EXPORTED");
  const bytes=readFileSync(encrypted);
  assert.equal(bytes.includes(Buffer.from("new wallet A")),false);
  const fresh=join(root,"new-machine");process.env.XDG_DATA_HOME=fresh;process.env.XDG_CONFIG_HOME=fresh;
  assert.throws(()=>importHandover(encrypted,Buffer.from("wrong password"),pass),/INVALID_MIGRATION/);
  bytes[bytes.length-1]^=1;writeFileSync(join(root,"corrupt.bin"),bytes);
  assert.throws(()=>importHandover(join(root,"corrupt.bin"),transportKey,pass),/INVALID_MIGRATION/);
  assert.equal(importHandover(encrypted,transportKey,pass).state,"IMPORTED");
  const newOwner=new Vault(pass,false);
  try{
    assert.equal(newOwner.readRecoveryKey(f.nodes[0].pin,f.wallet,"separate-key"),undefined);
    const bHeadKey="head/"+f.nodes[1].pin.environment+"/"+f.nodes[1].pin.instance_id;
    const bhead=newOwner.get(bHeadKey);
    newOwner.set(bHeadKey,{...bhead,sequence:bhead.sequence+1,hash:"01".repeat(32),pending:undefined});
    const conflict=await checkHandover(newOwner);
    assert.equal(conflict.state,"PENDING");
    assert.equal(conflict.nodes.find(n=>n.alias==="B").reason,"NODE_PROGRESS_CONFLICT");
    newOwner.set(bHeadKey,bhead);
    const tls=(await import("node:https")).default, real=tls.request;
    tls.request=function(options,...rest){
      if(options.port===new URL(f.nodes[1].url).port)throw Error("OFFLINE");
      return real.call(this,options,...rest);
    };
    try{
      const limited=await checkHandover(newOwner);
      assert.equal(limited.nodes.find(n=>n.alias==="A").state,"VERIFIED");
      assert.equal(limited.nodes.find(n=>n.alias==="B").state,"UNCONFIRMED");
    }finally{tls.request=real}
    const aligned=await checkHandover(newOwner);assert.equal(aligned.state,"READY",JSON.stringify(aligned));
    assert.equal((await checkHandover(newOwner)).state,"READY");
    assert.equal(newOwner.get(key(1)).value,undefined);
    assert.equal(newOwner.get(key(1)).pending,undefined);
    assert.equal(newOwner.get(key(0)).version,"2");
    assert.equal(importHandover(encrypted,transportKey,pass).state,"ALREADY_IMPORTED");
  }finally{newOwner.close()}
  assert.equal((await run("B","password-status")).result.applied_version,"2");
  const controller=new Vault(pass,false);
  const tls=(await import("node:https")).default, originalRequest=tls.request;
  try {
    tls.request=function(o,...args){
      if(o.port===new URL(f.nodes[1].url).port)throw Error("OFFLINE");
      return originalRequest.call(this,o,...args);
    };
    const partial=await rotateOwner(controller,"owner-key-2");
    assert.equal(partial.nodes[0].state,"VERIFIED",JSON.stringify(partial));
    assert.equal(partial.nodes[1].state,"UNCONFIRMED");
    tls.request=originalRequest;
    const completed=await rotateOwner(controller,"owner-key-2");
    assert.equal(completed.state,"COMPLETE",JSON.stringify(completed));
  }finally{tls.request=originalRequest;controller.close();}
  const rotated=new Vault(pass,false);
  try {assert.equal((await checkHandover(rotated)).state,"READY");}finally{rotated.close();}
  assert.equal(v.get(key(1)).pending,"change-B");
  assert.equal(v.get(key(0)).version,"2");
}finally{v.close()}
