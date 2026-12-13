import test from "node:test";
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import {fields,encode,hash} from "../dist/protocol/wire.js";
test("instance bootstrap bodies and hashes match Go's four public vectors",()=>{
 const vectors=JSON.parse(readFileSync(new URL("../../../protocol/testdata/v1/instance_init_v1.json",import.meta.url)));
 for(const v of vectors){
  const raw=encode(fields(1,v.instanceId,v.operationId,v.nodeRole,v.environment,Buffer.from(v.ownerPublicKey,"hex"),1));
  assert.equal(raw.toString("hex"),v.cborHex);
  assert.equal(hash("agent-wallet/instance-init-intent/v1",raw).toString("hex"),v.hashHex);
 }
});
