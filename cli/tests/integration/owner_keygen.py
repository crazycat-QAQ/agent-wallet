"""Exercise wallet-owner against two disposable, unsealed walletd processes."""
from contextlib import ExitStack
from pathlib import Path
import json
import os
import secrets
import socket
import sqlite3
import subprocess
import tempfile
import time
from owner_bootstrap import Deployment

def secret_fd(stack, value):
    r,w = os.pipe()
    stack.callback(os.close,r)
    with os.fdopen(w,"wb") as out:
        out.write(value.encode())
    return r

def start(d, name, stack):
    with ExitStack() as fds:
        fd=secret_fd(fds,d.passwords[name])
        log=stack.enter_context((d.root/name/"run.log").open("ab"))
        process=subprocess.Popen([d.walletd,"run","--config",d.root/name/"config.json","--password-fd",str(fd)],
                                 env=d.env,pass_fds=[fd],stdout=log,stderr=log)
    def stop():
        process.terminate()
        try: process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
    stack.callback(stop)
    for _ in range(100):
        if process.poll() is not None:
            raise RuntimeError((d.root/name/"run.log").read_text()[-600:])
        try:
            with socket.create_connection(("127.0.0.1",d.ports[name]),timeout=.3): return
        except OSError: time.sleep(.1)
    raise RuntimeError("node did not listen")

def authorize(d, action, wallet, task, expected=0, use_files=False, backup_profile=None):
    with ExitStack() as fds:
        args=[d.owner,"mpc",action,wallet,"--local","A","--policy","B","--task",task]
        if backup_profile:args.extend(["--backup-a",backup_profile,"--backup-b",backup_profile])
        owner=secret_fd(fds,d.passwords["owner"])
        args.extend(["--passphrase-fd",str(owner)])
        descriptors=[owner]
        if action!="bind":
            for side in ("a","b"):
                if use_files:
                    key=d.root/(task+"-"+side+".raw")
                    key.write_bytes(secrets.token_bytes(32))
                    args.extend(["--recovery-"+side,str(key)])
                wallet_password=secrets.token_hex(24)
                d.passwords[(wallet,side)]=wallet_password
                fd=secret_fd(fds,wallet_password)
                descriptors.append(fd)
                args.extend(["--password-"+side+"-fd",str(fd)])
            args.append("--remember-a")
        result=subprocess.run(args,env=d.env,pass_fds=descriptors,capture_output=True,timeout=45)
        if result.returncode!=expected: raise RuntimeError((result.stdout+result.stderr).decode()[:1000])
        if expected==1:
            assert not result.stdout
            return
        return json.loads(result.stdout)

def finish(d,task,state):
    until=time.monotonic()+150
    while True:
        view=json.loads(d.cli("task","status",task,partial_status=True))
        assert view["task_id"] == task
        if view["state"]==state: break
        if time.monotonic()>until: raise RuntimeError(str(view))
        time.sleep(.5)
    if state=="CREATE_COMMITTED":
        a,b=[n["commit"] for n in view["nodes"]]
        assert a["config"]==b["config"] and a["session"]==b["session"]
    return view

def checks(d, stage):
    with ExitStack() as fds:
        fd=secret_fd(fds,d.passwords["owner"])
        subprocess.run(["node",Path(__file__).with_name("owner_keygen_checks.mjs"),stage,str(fd)],
                       env=d.env,pass_fds=[fd],check=True,timeout=30)

def bind_created_wallet(d, task):
    wallet, pair = task["wallet"], task["pair_id"]
    assert wallet == "W1" and task["key_ref"] == wallet and len(bytes.fromhex(pair)) == 32
    cli_dir = Path(__file__).resolve().parents[2]
    entry = [os.environ["WALLET_AGENT"]] if "WALLET_AGENT" in os.environ else ["node", cli_dir/"agent/dist/main.js"]
    password = secrets.token_hex(16)
    def agent(*args, retryable=()):
        with ExitStack() as fds:
            fd = secret_fd(fds, password)
            cli = subprocess.run([*entry, *args, "--json", "--passphrase-fd", str(fd)],
                                 env=d.env, pass_fds=[fd], capture_output=True, timeout=45)
        reply = json.loads(cli.stdout)
        if cli.returncode:
            error = reply.get("error", {})
            if error.get("walletd_code") in retryable:
                return reply
            raise RuntimeError(f"Agent {args[:2]} failed: {error}")
        return reply

    config = Path(d.env["XDG_CONFIG_HOME"])/"agent-wallet"
    config.mkdir(mode=0o700)
    (config/"config.json").write_text(json.dumps({
        "version": 1, "agentSocket": str(d.root/"A/run/agent.sock"),
        "defaults": {"chain": "dev"}, "chains": {"dev": {"chainId": "1", "rpcUrl": "http://localhost"}},
    }))
    public = agent("agent", "init")["public_key"]
    template = cli_dir.parent/"protocol/testdata/policy-manifest-v1/vectors.json"
    spec = json.loads(template.read_text())["vectors"][0]["input"]
    for field in ("environment", "instance", "wallet", "policyVersion", "previousHash"):
        del spec[field]
    now = int(time.time()*1000)
    spec.update(keyRef=task["key_ref"], agentPublicKey=public, notBefore=str(now-5000), expiresAt=str(now+900000))
    source, manifest = d.root/"w1.json", d.root/"w1.b64"
    source.write_text(json.dumps(spec))
    d.cli("policy", "compile", wallet, "--local", "A", "--spec", source, "--manifest", manifest)
    args = ("binding", "draft", "APP1", "--local", "A", "--policy", "B", "--wallet", wallet, "--manifest", manifest)
    wrong = ("0" if pair[0] != "0" else "1") + pair[1:]
    d.cli(*args, "--pair", wrong, ok=False)
    d.cli(*args)
    agent("agent", "prove-binding", "--application", "APP1", "--environment", "test", "--instance", "A", "--wallet", wallet)
    installed = json.loads(d.cli("binding", "draft", "APP1", "--wait-install"))
    assert installed["state"] == "POLICY_INSTALLED"
    deadline = time.monotonic() + 45
    while True:
        reply = agent("wallet", "list", retryable=("POLICY_SYNC_PENDING", "TRANSACTION_IN_USE"))
        if reply.get("wallets"):
            assert [w["wallet_id"] for w in reply["wallets"]] == [wallet]
            return
        if time.monotonic() >= deadline:
            raise RuntimeError(f"A did not expose W1 after B installed APP1: {reply.get('error', 'empty list')}")
        time.sleep(.5)

def unlock_created_wallet(d, task):
    drop = d.root/"drop-unlock.mjs"
    drop.write_text('''import https from "node:https";
import {writeFileSync} from "node:fs";
const request=https.request;
https.request=function(options, cb) {
  if(options.path !== "/v1/admin/peer-control") return request.call(this,options,cb);
  return request.call(this,options,res=>{
    const parts=[]; res.on("data",chunk=>parts.push(chunk));
    res.on("end",()=>{
      if(res.statusCode !== 200) process.exit(92);
      const payload=JSON.parse(Buffer.concat(parts)).payload;
      writeFileSync(new URL("./original-expiry", import.meta.url), String(JSON.parse(Buffer.from(payload,"base64")).expires_at));
      process.exit(91);
    });
  });
};''')
    for node in ("A", "B"):
        args = ["wallet", "unlock", "W1", "--node", node, "--operation", "U1-"+node, "--seconds", "120"]
        with ExitStack() as fds:
            owner = secret_fd(fds, d.passwords["owner"])
            password = secret_fd(fds, d.passwords[("W1",node.lower())])
            env = dict(d.env, NODE_OPTIONS="--import="+str(drop)) if node == "A" else d.env
            cli = subprocess.run([d.owner,*args,"--passphrase-fd",str(owner),"--password-"+node.lower()+"-fd",str(password)],
                                 env=env, pass_fds=[owner,password], capture_output=True, timeout=45)
            assert cli.returncode == (91 if node == "A" else 0), (node, cli.stderr.decode())
        # A lost its original response. The exact same command recovers the same live lease.
        receipt = json.loads(d.cli(*args))
        assert receipt["state"] == "LEASE_ISSUED" and receipt["instance_id"] == node
        assert receipt["wallet_id"] == "W1" and receipt["active_config_id"] == task["nodes"][0]["commit"]["config"]
        assert receipt["expires_at"] > int(time.time()*1000)
        if node == "A":
            assert receipt["expires_at"] == int((d.root/"original-expiry").read_text())
        else:
            assert receipt == json.loads(cli.stdout)
        assert json.loads(d.cli(*args)) == receipt

def run(d):
    d.bootstrap()
    db_path=d.root/"data"/"wallet-owner"/"owner.sqlite"
    with sqlite3.connect(db_path) as db:
        before=db.execute("SELECT name,value FROM vault ORDER BY name").fetchall()
        db.execute("""CREATE TRIGGER fail_second_key BEFORE INSERT ON vault
                      WHEN NEW.name='recovery-key/test/B/W1/CREATE1'
                      BEGIN SELECT RAISE(ABORT,'injected write failure'); END""")
        authorize(d,"create","W1","CREATE1",1)
        assert db.execute("SELECT name,value FROM vault ORDER BY name").fetchall()==before
        db.execute("DROP TRIGGER fail_second_key")
    with ExitStack() as stack:
        start(d,"A",stack)
        partial=authorize(d,"create","W1","CREATE1",2)
        assert partial["nodes"][0]["phase"]!="UNCONFIRMED" and partial["nodes"][1]["phase"]=="UNCONFIRMED",partial
        pending=json.loads(d.cli("task","status","CREATE1",ok=False))
        assert pending["state"]=="PENDING" and pending["nodes"][1]["phase"]=="UNCONFIRMED"
        start(d,"B",stack)
        checks(d,"delivery")
        d.cli("mpc","create","W1","--local","A","--policy","B","--task","CREATE1")
        d.cli("task","submit","CREATE1")
        protector = d.root/"unavailable-protector.mjs"
        protector.write_text('''import https from "node:https";
const request = https.request;
https.request = function(options, ...args) {
  if (options.path.endsWith(":protector-status")) throw Error("TEST_PROTECTOR_UNAVAILABLE");
  return request.call(this, options, ...args);
};''')
        env = d.env
        try:
            d.env = dict(env, NODE_OPTIONS="--import="+str(protector))
            first = finish(d,"CREATE1","CREATE_COMMITTED")
        finally:
            d.env = env
        assert first["nodes"][0]["password_check"] == {"state":"PENDING","reason":"TEST_PROTECTOR_UNAVAILABLE"}
        assert "password_check" not in first["nodes"][1]
        retried = finish(d,"CREATE1","CREATE_COMMITTED")
        assert retried["nodes"][0]["commit"] == first["nodes"][0]["commit"] and "password_check" not in retried["nodes"][0]
        assert all(n["backup_catalog"] == {"state":"SAVED"} for n in retried["nodes"]), retried
        current=json.loads(d.cli("recovery","status","W1","--node","B"))
        assert current["config"] == first["nodes"][0]["commit"]["config"] and current["pair_id"] == first["pair_id"], current
        checks(d,"evidence")
        events=json.loads(d.cli("task","events","CREATE1"))
        assert all(n["binding_cursor"] and n["mpc_cursor"] for n in events["nodes"])
        again=json.loads(d.cli("task","events","CREATE1"))
        assert all(not n["binding_events"] and not n["mpc_events"] for n in again["nodes"])
        assert json.loads(d.cli("mpc","create","W1","--local","A","--policy","B"))["result"]["config"]==first["nodes"][0]["commit"]["config"]
        bind_created_wallet(d, first)
        unlock_created_wallet(d, first)
        d.cli("mpc","keygen","W1","--local","A","--policy","B",ok=False)
        authorize(d,"create","W2","CREATE2",use_files=True)
        checks(d,"imported-keys")
        # Model a pre-upgrade task in this disposable vault: exact signed grant, external keys only.
        with sqlite3.connect(db_path) as db:
            count=db.execute("DELETE FROM vault WHERE name LIKE 'recovery-key/%/W2/CREATE2'").rowcount
            assert count==2
        d.cli("mpc","create","W2","--local","A","--policy","B","--task","CREATE2")
        finish(d,"CREATE2","CREATE_COMMITTED")
        authorize(d,"bind","W3","BIND3")
        finish(d,"BIND3","BINDING_COMPLETED")
        authorize(d,"keygen","W3","KEYGEN3")
        finish(d,"KEYGEN3","CREATE_COMMITTED")
        checks(d,"all-keys")
        print("W1 created, bound, discovered and unlocked on A/B. Lost A unlock response recovered. W2 import and W3 bind/keygen passed.")

if __name__=="__main__":
    os.umask(0o077)
    with tempfile.TemporaryDirectory(dir="/private/tmp" if os.path.isdir("/private/tmp") else "/tmp") as root:
        run(Deployment(root))
