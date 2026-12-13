// Run against the installed executable, including when installed via a prefix.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync, realpathSync } from "node:fs";
import { dirname, join } from "node:path";

const executable=process.argv[2];
const root=dirname(dirname(realpathSync(executable)));
const pkg=JSON.parse(readFileSync(join(root,"package.json")));
const run=(...args)=>JSON.parse(execFileSync(executable,[...args,"--json"],{encoding:"utf8"}));
assert.equal(run("--version").cli_version,pkg.version);
const help=run("--help").usage;
const folder=join(root,"skills","agent-wallet");
const entry=readFileSync(join(folder,"SKILL.md"),"utf8");
assert.match(entry,/^---\nname: agent-wallet\ndescription: .+\n---\n/);
const references=[...entry.matchAll(/\]\((references\/[a-z-]+\.md)\)/g)].map(match=>match[1]);
assert.deepEqual(references.sort(),["references/operations.md","references/recovery.md"]);
const text=[entry,...references.map(file=>readFileSync(join(folder,file),"utf8"))].join("\n");
assert.match(help,/--profile NAME/);
assert.match(entry,/PROFILE_REQUIRED/);
assert.match(entry,/wallet-cli --profile business wallet list --json/);
for(const file of references)assert.match(readFileSync(join(folder,file),"utf8"),/--profile business/);
for(const noun of ["agent","wallet","config","status","address","balance","quota","gas","abi","contract","send","tx","events"]){
  assert.match(help,new RegExp("\\b"+noun+"\\b"));
  assert.match(text,new RegExp("\\b"+noun+"\\b"));
}
for(const concept of ["--dry-run","--auto-confirm","--business-key","--plan-hash","--grant-id","--on-chain","--observation","nonce_finalized","receipt_success","RESULT_UNKNOWN","IDEMPOTENCY_CONFLICT"])assert.ok(text.includes(concept),concept);
console.log("Installed wallet-cli "+pkg.version+" and both skill references verified");
