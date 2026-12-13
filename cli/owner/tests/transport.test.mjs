import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { post } from "../dist/nodes/transport.js";
import { backupOrigin } from "../dist/wallets/recovery-server.js";

test("backup origins preserve the exact HTTPS authority hashed by walletd", () => {
  for (const url of ["https://Backup.example:443","https://[::1]:9444","https://walletd-s:9444"])
    assert.equal(backupOrigin(url),url);
  for (const url of ["http://s","https://s:0","https://s/","https://user@s","https://s?query","https://s#frag","https://s\\other"])
    assert.throws(()=>backupOrigin(url),/INVALID_BACKUP_ENDPOINT/);
});

test("backup registration maps sealed and rejected plain-text responses", async (t) => {
  const dir=mkdtempSync(join(tmpdir(),"owner-s-"));
  const path=join(dir,"s.sock"), node={endpoint:"unix://"+path};
  let status;
  const server=http.createServer((req,res)=>{
    req.resume();
    res.writeHead(status);
    res.end(status===503?"backup sealed":"backup request rejected");
  });
  await new Promise((resolve,reject)=>server.once("error",reject).listen(path,resolve));
  t.after(async ()=>{
    await new Promise(resolve=>server.close(resolve));
    rmSync(dir,{recursive:true,force:true});
  });
  for (const [code,error] of [[503,"BACKUP_SERVER_UNAVAILABLE"],[409,"BACKUP_GRANT_CONFLICT"],[403,"BACKUP_REGISTRATION_REJECTED"]]) {
    status=code;
    await assert.rejects(post(node,"/v1/backup/register",{}),{message:error});
  }
});

test("local admin socket prepares the command only after connection", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "owner-http-"));
  const path = join(dir, "a.sock");
  const registration = { endpoint: "unix://" + path };
  let allocations = 0;
  const prepare = () => ({ sequence: ++allocations });
  try {
    await assert.rejects(post(registration, "/test", prepare));
    assert.equal(allocations, 0);
    const server = http.createServer(async (req, res) => {
      const chunks = [];
      for await (const chunk of req) chunks.push(chunk);
      res.end(Buffer.concat(chunks));
    });
    await new Promise((resolve, reject) =>
      server.once("error", reject).listen(path, resolve),
    );
    try {
      assert.deepEqual(await post(registration, "/test", prepare), {
        sequence: 1,
      });
    } finally {
      await new Promise((resolve) => server.close(resolve));
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
