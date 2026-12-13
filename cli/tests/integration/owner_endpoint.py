"""Check management certificate renewal, offline copy and pin mismatch using an installed Owner CLI."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
from contextlib import ExitStack
from owner_bootstrap import Deployment,port
from owner_keygen import start,authorize,finish

def run(root):
    d=Deployment(str(root))
    d.bootstrap()
    with ExitStack() as processes:
        start(d,"A",processes)
        original=processes.enter_context(ExitStack())
        start(d,"B",original)
        authorize(d,"create","W1","CREATE1")
        created=finish(d,"CREATE1","CREATE_COMMITTED")
        args=("--wallet","W1")
        before=json.loads(d.cli("node","checkpoint","B",*args))
        assert before["config"]==created["nodes"][1]["commit"]["config"]
        original.close()
        # Copy only after orderly shutdown, carrying SQLite, journals, packages and identity.
        old=root/"B"; moved=root/"migrated-directory"
        shutil.copytree(old,moved,ignore=shutil.ignore_patterns("run","run.log"))
        (moved/"run").mkdir(mode=0o700)
        pem,key=moved/"new.pem",moved/"new.key"
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=localhost","-addext","subjectAltName=IP:127.0.0.1","-out",pem,"-keyout",key],check=True,capture_output=True)
        cfg=moved/"config.json"
        content=json.loads(cfg.read_text().replace(str(old)+"/",str(moved)+"/"))
        d.ports["B"]=port()
        content.update(owner_https_listen_address="127.0.0.1:"+str(d.ports["B"]),owner_https_certificate_file=str(pem),owner_https_private_key_file=str(key))
        cfg.write_text(json.dumps(content))
        # start() expects configs under the registered alias; use that config path
        # while all data, key and listener paths point at the new directory.
        (old/"config.json").write_text(json.dumps(content))
        start(d,"B",processes)
        endpoint="https://127.0.0.1:"+str(d.ports["B"])
        d.cli("node","change-endpoint","B",*args,"--endpoint",endpoint,ok=False)
        wrong=root/"A/pin.json"
        d.cli("node","change-endpoint","B",*args,"--endpoint",endpoint,"--ca",pem,"--pin",wrong,
              "--fingerprint",hashlib.sha256(wrong.read_bytes()).hexdigest(),ok=False)
        after=json.loads(d.cli("node","change-endpoint","B",*args,"--endpoint",endpoint,"--ca",pem))
        for field in ("device","instance","owner_version","recipient_version","sequence","command_hash","binding","config","ledger_version","ledger_hash","audit_hash"):
            assert before[field]==after[field],field
        assert json.loads(d.cli("node","checkpoint","B",*args))["audit_hash"]==before["audit_hash"]
        print("ENDPOINT_VERIFIED",after["instance"],after["device"],after["config"],after["ledger_version"],after["audit_hash"],flush=True)

if __name__=="__main__":
    os.umask(0o077)
    with tempfile.TemporaryDirectory(dir="/tmp") as folder:run(Path(folder).resolve())
