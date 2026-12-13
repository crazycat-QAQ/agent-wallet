import test from "node:test";
import assert from "node:assert/strict";
import {backupTrust} from "../dist/wallets/recovery-server.js";

test("only the local-copy choice may vary for the same registered S", () => {
  const url="https://localhost:9448", ca="fixture";
  const endpoint={URL:"https://walletd-s:9444",CertificateSHA256:"a".repeat(64),Service:{InstanceID:"S"},GrantVersion:1,LocalAlso:true};
  const remote={...endpoint,LocalAlso:false};
  for (const [first,second] of [[endpoint,remote],[remote,endpoint]]) {
    const old=backupTrust(undefined,url,ca,first);
    const both=backupTrust(old,url,ca,second);
    assert.equal(both.profile,old.profile);
    assert.equal(both.alternate,backupTrust(undefined,url,ca,second).profile);
    assert.notEqual(both.profile,both.alternate);
    assert.equal(backupTrust(both,url,ca,first),both);
    assert.equal(backupTrust(both,url,ca,second),both);
    for (const change of [{URL:url},{CertificateSHA256:"b".repeat(64)},{Service:{InstanceID:"T"}},{GrantVersion:2}])
      assert.throws(()=>backupTrust(both,url,ca,{...second,...change}),/BACKUP_SERVER_CONFLICT/);
    assert.throws(()=>backupTrust(old,url,"other",second),/BACKUP_SERVER_CONFLICT/);
  }
});
