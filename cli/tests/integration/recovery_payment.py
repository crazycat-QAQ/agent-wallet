"""Exercise a packed Owner/Agent installation after losing the entire old Local."""
import base64
import hashlib
import json
import os
import secrets
import shutil
import sqlite3
import subprocess
import time
from contextlib import ExitStack, closing
from pathlib import Path
from owner_keygen import secret_fd, start


def prepare_server(d,root,nodes):
    import ssl
    d.initialize_node("S","backup")
    start(d,"S",nodes)
    ca=root/"S/tls.pem"
    service=json.loads((root/"S/pin.json").read_bytes())
    leaf=hashlib.sha256(ssl.PEM_cert_to_DER_cert(ca.read_text())).hexdigest()
    ep=dict(URL="https://127.0.0.1:"+str(d.ports["S"]),CertificateSHA256=leaf,Service=service,GrantVersion=1,LocalAlso=True)
    profile=hashlib.sha256(b"walletd/backup/endpoint/v1\0"+json.dumps(ep,separators=(",",":")).encode()).hexdigest()
    bundle=root/"S/connection.json"
    bundle.write_text(json.dumps(dict(side="S",owner=ep["URL"],backup=ep["URL"],pin=(root/"S/pin.json").read_text(),
                                      ca=ca.read_text(),certificate=ca.read_text())))
    digest=hashlib.sha256(bundle.read_bytes()).hexdigest()
    for side in ("A","B"):
        config=root/side/"config.json"
        options=json.loads(config.read_bytes());options["backup_endpoints"]=[ep];config.write_text(json.dumps(options))
        args=["backup","register","W1","--node",side,"--server",bundle,"--fingerprint"]
        d.cli(*args,"0"*64,ok=False)
        receipt=json.loads(d.cli(*args,digest))
        assert receipt["instance_id"]==side and receipt["profile"]==profile
        assert json.loads(d.cli(*args,digest))==receipt
    return profile


def migrate_with_offline_keys(d, root):
    # Keep both nodes' recovery keys separate from the one-time Owner handover.
    offline, transfer = secrets.token_hex(20), secrets.token_hex(20)
    def archive(group, action):
        keys = group == "recovery-keys"
        with ExitStack() as fds:
            owner = secret_fd(fds,d.passwords["owner"])
            fd = secret_fd(fds,offline if keys else transfer)
            result = subprocess.run([d.owner,group,action,"--archive",root/(group+".bin"),
                                     "--archive-fd" if keys else "--migration-fd",str(fd),
                                     "--passphrase-fd",str(owner),"--json"],env=d.env,
                                    pass_fds=(owner,fd),check=True,stdout=subprocess.PIPE,timeout=45)
            return json.loads(result.stdout)
    exported = archive("recovery-keys","export")
    assert exported["count"] == 2
    assert archive("recovery-keys","check")["digest"] == exported["digest"]
    archive("handover","export")
    d.env["XDG_DATA_HOME"]=str(root/"migrated-owner")
    d.passwords["owner"]=secrets.token_hex(16)
    archive("handover","import")
    assert archive("recovery-keys","check")["missing_locally"] == 2
    assert archive("recovery-keys","import")["imported"] == 2
    assert archive("recovery-keys","import")["imported"] == 0
    d.cli("handover","check")
    print("Owner handover and offline import of A/B recovery keys verified.", flush=True)

def exercise(d,root,nodes,old_node,agent_env,call,close_agent,rpc,url,wallet,keyref,spec,manifest,address,to,backup_server=False):
    def recovery(action,*args,passwords=(),drop=None,error=None,rpc_fault=None):
        env=d.env
        if drop or rpc_fault:
            hook=Path(__file__).with_name("drop_recovery_reply.mjs").resolve()
            env=dict(env,NODE_OPTIONS="--import="+hook.as_uri())
        if drop:
            alias,path,state=drop
            env.update(DROP_PORT=str(d.ports[alias]),DROP_PATH=path,DROP_STATE=state)
        if rpc_fault:
            env["RECOVERY_RPC_FAULT"]=rpc_fault
        with ExitStack() as handles:
            ofd=secret_fd(handles,d.passwords["owner"])
            flags=["--passphrase-fd",str(ofd)]
            fds=[ofd]
            for side in passwords:
                fd=secret_fd(handles,d.passwords[(wallet,side)])
                flags.extend(["--password-"+side+"-fd",str(fd)])
                fds.append(fd)
            p=subprocess.run([d.owner,"recovery",action,wallet,"--recovery","REC1",*map(str,args),*flags],
                             env=env,pass_fds=fds,capture_output=True,timeout=50)
            if drop or rpc_fault=="lose-broadcast-reply":
                assert p.returncode==91,(action,p.returncode,p.stderr.decode())
                return
            if error:
                assert p.returncode and error in p.stderr.decode(),(action,p.returncode,p.stderr.decode())
                return
            if p.returncode==2 and p.stdout and json.loads(p.stdout).get("state") in ("PENDING","AWAITING_LOCAL_SYNC"):
                return json.loads(p.stdout)
            if p.returncode:
                logs={alias:(root/alias/"run.log").read_text()[-450:] for alias in ("A2","B") if (root/alias/"run.log").exists()}
                raise RuntimeError((action,p.stderr.decode(),p.stdout.decode()[:300],logs))
            return json.loads(p.stdout)
    def poll(fn,done,timeout=120):
        end=time.monotonic()+timeout
        while True:
            result=fn()
            if done(result): return result
            if time.monotonic()>=end: raise RuntimeError(result)
            time.sleep(.5)

    if backup_server:
        migrate_with_offline_keys(d,root)
    inventory=json.loads(d.cli("recovery","catalog",wallet,"--task","CREATE1"))
    digest=inventory[0]["package_id"]
    offsite=root/"owner-backup.bin"
    source=[] if backup_server else ["--source-file",offsite]
    supply=["--ca",root/"S/tls.pem"] if backup_server else source
    if not backup_server:
        shutil.copyfile(root/"A"/"db.recovery-packages"/digest,offsite)
        assert hashlib.sha256(base64.b64decode(json.loads(offsite.read_bytes())["Ciphertext"],validate=True)).hexdigest()==digest
    d.initialize_node("A2","local")
    config=root/"A2"/"config.json"
    new=json.loads(config.read_text())
    old=json.loads((root/"A"/"config.json").read_text())
    for k in ("evm_rpc_profiles","evm_preparation"):new[k]=old[k]
    if backup_server:new["backup_endpoints"]=old["backup_endpoints"]
    config.write_text(json.dumps(new))
    start(d,"A2",nodes)
    rpc(url,"evm_setAutomine",False)
    plan=call("send","native","--to",to,"--amount","0.05","--business-key","R9",
              "--from-address-id",address["address_id"],"--gas-limit","21000","--max-fee-per-gas-wei","2000000000","--max-priority-fee-per-gas-wei","1000000000")
    assert int(plan["nonce"])==9
    result=call("tx","confirm",plan["request_id"],"--plan-hash",plan["plan_hash"],drop="eth_sendRawTransaction")
    if result is not None:
        poll(lambda:call("tx","resume",plan["request_id"],drop="eth_sendRawTransaction"),lambda v:v is None)
    assert rpc(url,"eth_getTransactionCount",address["address"],"latest")=="0x9"
    close_agent(None,None,None)
    old_node.close()
    (root/"A").rename(root/"lost-device")
    freeze=("--task","CREATE1","--new-local","A2",*source)
    if not backup_server:
        recovery("freeze",*freeze[:4],error="OFF_DEVICE_BACKUP_FILE_REQUIRED")
    recovery("freeze",*freeze,drop=("B","/v1/admin/recovery/local:start","RECOVERY_LOCKED"))
    assert recovery("freeze",*freeze)["state"]=="RECOVERY_LOCKED"
    print("FROZEN",plan["request_id"],digest,flush=True)
    if backup_server:
        recovery("pair","--peer-profile","B","--seconds","4","--operation","PAIR1",drop=("B","/v1/admin/instances:pair",""))
        time.sleep(4.1)
        recovery("pair","--peer-profile","B","--seconds","300","--operation","PAIR2",drop=("B","/v1/admin/instances:pair",""))
        recovery("pair","--peer-profile","B","--operation","PAIR1",error="PAIR_ATTEMPT_RETIRED")
    else:
        recovery("pair","--peer-profile","B",drop=("B","/v1/admin/instances:pair",""))
    recovery("pair","--peer-profile","B",drop=("A2","/v1/admin/peer-control","CERTIFICATE_READY"))
    pair=recovery("pair","--peer-profile","B")
    assert pair["state"]=="PAIRED"
    d.passwords[(wallet,"a")]=secrets.token_hex(24)
    result=recovery("replace",*supply,passwords=("a","b"))
    if result["state"]=="PENDING" and any(n.get("reason") not in (None,"NODE_REJECTED_NOT_FOUND","NODE_REJECTED_OPERATION_NOT_FOUND") for n in result["nodes"]):
        raise RuntimeError(result)
    gen=poll(lambda:recovery("replace",*supply,passwords=("a","b")),lambda v:v["state"]=="DEVICE_REPLACED_RECOVERY_LOCKED")
    print("DUAL_COMMIT",pair["pair_id"],gen["session_id"],gen["config"],flush=True)
    for side,alias in (("a","A2"),("b","B")):
        assert recovery("unlock","--node",alias,"--operation","recover-"+alias,"--seconds","600",passwords=(side,))["state"]=="WALLET_UNLOCKED"
    risks=recovery("risks")
    group,=[g for g in risks["groups"] if g["at_risk"]]
    assert group["nonce"]==9 and any(x["request_id"]==plan["request_id"] for x in group["versions"])
    # A2 has a genuinely new Agent credential and no access to K1's journal.
    agent_env.update(XDG_CONFIG_HOME=str(root/"new-config"),XDG_DATA_HOME=str(root/"new-data"))
    cfg=Path(agent_env["XDG_CONFIG_HOME"])/"agent-wallet"
    cfg.mkdir(parents=True,mode=0o700)
    settings=json.loads((Path(d.env["XDG_CONFIG_HOME"])/"agent-wallet/config.json").read_text())
    settings["agentSocket"]=str(root/"A2/run/agent.sock")
    (cfg/"config.json").write_text(json.dumps(settings))
    pub=call("agent","init",password=True)["public_key"]
    assert pub!=spec["agentPublicKey"]
    new_spec=dict(spec,agentPublicKey=pub,agentID="W1-new-agent",bindingVersion="2",agentVersion="1")
    new_file=root/"new-policy.json";new_file.write_text(json.dumps(new_spec))
    new_manifest=root/"new-policy.b64"
    d.cli("policy","compile",wallet,"--local","A","--previous",manifest,"--spec",new_file,"--manifest",new_manifest)
    app=("--operation","APP2")
    assert recovery("draft",*app,"--manifest",new_manifest)["state"]=="DRAFT"
    call("agent","unlock",password=True)
    claim=call("agent","prove-binding","--application","APP2","--environment","test","--instance","A2","--wallet",wallet,
               "--recovery","REC1","--source-instance","A","--key-ref",keyref)
    assert claim["state"]=="PROVED"
    recovery("complete",*app,error="UNSETTLED_RECOVERY_RISK")
    fees={"MaxGasLimit":"21000","MaxFeePerGas":"4000000000","MaxPriorityFeePerGas":"2000000000"}
    groups=root/"groups.json"
    groups.write_text(json.dumps([dict(Chain="8453",Sender=address["address"],Nonce=9,Fees=fees)]))
    batch=("--batch","BATCH9")
    if not backup_server:
        short=("--batch","EXPIRED9")
        first=recovery("cancel-plan",*short,"--spec",groups,"--gas-budget-wei","84000000000014","--seconds","4")
        confirm=(*short,"--plan-hash",first["plan_hash"])
        recovery("cancel-confirm",*confirm,drop=("B","/v1/admin/recovery/cancellations:confirm","BEFORE_SEND"))
        time.sleep(max(0,first["expires_at"]/1000-time.time())+.1)
        recovery("cancel-confirm",*confirm,error="CANCEL_APPROVAL_EXPIRED")
    quoted=recovery("cancel-plan",*batch,"--spec",groups,"--gas-budget-wei","84000000000014")
    confirmation=(*batch,"--plan-hash",quoted["plan_hash"])
    recovery("cancel-confirm",*confirmation,drop=("B","/v1/admin/recovery/cancellations:confirm","CANCELLATIONS_RESERVED"))
    receipt=recovery("cancel-confirm",*confirmation)
    assert receipt["state"]=="CANCELLATIONS_CONFIRMED"
    send=(*batch,"--index","0","--rpc",url)
    uncertain=poll(lambda:recovery("cancel-send",*send,rpc_fault="lookup-unavailable"),lambda v:v["state"]=="RESULT_UNKNOWN")
    assert uncertain["request"]==receipt["requests"][0] and uncertain["transaction_hash"].startswith("0x")
    recovery("cancel-send",*send,rpc_fault="lose-broadcast-reply")
    sent=recovery("cancel-send",*send,rpc_fault="reject-second-broadcast")
    assert sent["state"]=="SUBMITTED" and sent["transaction_hash"]==uncertain["transaction_hash"] and sent["request"]==uncertain["request"]
    rpc(url,"evm_mine")
    rpc(url,"evm_setAutomine",True)
    chain=rpc(url,"eth_getTransactionReceipt",sent["transaction_hash"])
    assert chain["status"]=="0x1" and chain["from"].lower()==chain["to"].lower()==address["address"].lower()
    def settled():
        receipt=recovery("cancel-reconcile",*batch,"--index","0")
        return receipt, recovery("risks")
    settled_receipt,risks=poll(settled,lambda v:not any(g["at_risk"] for g in v[1]["groups"]))
    print("SETTLED",sent["request"],sent["transaction_hash"],settled_receipt["state"],risks["ledger_version"],flush=True)

    recovery("complete",*app,drop=("B","/v1/admin/peer-control","RECOVERY_COMPLETED"))
    complete=poll(lambda:recovery("complete",*app),lambda v:v["state"]=="RECOVERY_COMPLETED")
    assert complete["policy_version"]=="2"
    for side,alias in (("a","A2"),("b","B")):
        with ExitStack() as handles:
            fd=secret_fd(handles,d.passwords[(wallet,side)])
            owner=secret_fd(handles,d.passwords["owner"])
            output=subprocess.check_output([d.owner,"wallet","unlock",wallet,"--node",alias,"--operation","active-"+alias,
                "--seconds","600","--password-"+side+"-fd",str(fd),"--passphrase-fd",str(owner)],env=d.env,pass_fds=(fd,owner))
            assert json.loads(output)["state"]=="LEASE_ISSUED"
    visible,=call("wallet","list")["wallets"]
    assert visible["wallet_id"]==wallet and int(visible["policy_version"])==2
    payer=call("address","derive","--business-key","restored-address")
    assert payer["address"].lower()==address["address"].lower()
    p=call("send","native","--to",to,"--amount","0.05","--business-key","R10","--from-address-id",payer["address_id"])
    assert int(p["nonce"])==10
    next_tx=call("tx","confirm",p["request_id"],"--plan-hash",p["plan_hash"])
    if "observation" not in next_tx:next_tx=poll(lambda:call("tx","resume",p["request_id"]),lambda v:"observation" in v)
    txhash=next_tx["observation"]["transaction_hash"]
    assert rpc(url,"eth_getTransactionReceipt",txhash)["status"]=="0x1"
    assert rpc(url,"eth_getTransactionCount",address["address"],"latest")=="0xb"
    print("RECOVERY_COMPLETED",wallet,payer["address"],p["request_id"],txhash,flush=True)

    # A2 and B have distinct state versions after the replacement. The
    # original task must resolve to each node's current recovery package.
    for alias in ("A2","B"):
        path=root/alias/"db"/"walletd.db"
        with closing(sqlite3.connect(path.as_uri()+"?mode=ro",uri=True)) as db:
            version,=db.execute("SELECT state_version FROM wallet_metadata WHERE instance_id=? AND wallet_id=?",(alias,wallet)).fetchone()
        node,=json.loads(d.cli("wallet","backup-health",wallet,"--wallet-version",str(version),"--task","CREATE1","--node",alias))["nodes"]
        assert node["alias"]==alias and node.get("result",{}).get("health",{}).get("state")=="HEALTHY",node
        print("POST_RECOVERY_BACKUP",alias,version,flush=True)

    # A fresh Agent after recovery uses an ordinary draft at A2. The policy
    # history and the possession proof still belong to the original A scope.
    close_agent(None,None,None)
    agent_env.update(XDG_DATA_HOME=str(root/"third-data"))
    third_pub=call("agent","init",password=True)["public_key"]
    assert third_pub not in (pub,spec["agentPublicKey"])
    third_spec=dict(new_spec,agentPublicKey=third_pub,agentID="W1-third-agent",bindingVersion="3")
    third_file=root/"third-policy.json";third_file.write_text(json.dumps(third_spec))
    third_manifest=root/"third-policy.b64"
    d.cli("policy","compile",wallet,"--local","A2","--previous",new_manifest,"--spec",third_file,"--manifest",third_manifest)
    d.cli("binding","draft","APP3","--local","A2","--policy","B","--wallet",wallet,"--manifest",third_manifest)
    call("agent","unlock",password=True)
    prove=("agent","prove-binding","--application","APP3","--environment","test","--instance","A2","--wallet",wallet)
    scope=("--source-instance","A","--key-ref",keyref)
    for wrong in ((),("--source-instance","other","--key-ref",keyref),("--source-instance","A","--key-ref","other"),(*scope,"--recovery","REC1")):
        rejected=call(*prove,*wrong,ok=False)
        assert rejected["error"]["code"]=="INVALID_PROTOCOL",rejected
    claim=call(*prove,*scope)
    assert claim["state"]=="PROVED" and call(*prove,*scope)==claim
    assert json.loads(d.cli("binding","draft","APP3","--wait-install"))["state"]=="POLICY_INSTALLED"
    visible,=call("wallet","list")["wallets"]
    assert visible["wallet_id"]==wallet and int(visible["policy_version"])==3
    print("POST_RECOVERY_REBIND",wallet,visible["policy_version"],flush=True)

    # The lost A remains a registered endpoint. Do not freeze the only
    # controller when it cannot finish a subsequent handover or rotation.
    archive=root/"blocked-handover.bin"
    with ExitStack() as handles:
        owner=secret_fd(handles,d.passwords["owner"])
        migration=secret_fd(handles,secrets.token_hex(24))
        result=subprocess.run([d.owner,"handover","export","--archive",archive,"--migration-fd",str(migration),
                               "--passphrase-fd",str(owner),"--json"],env=d.env,pass_fds=(owner,migration),capture_output=True,timeout=45)
        assert result.returncode==1 and json.loads(result.stdout)["error"]["code"]=="REPLACED_LOCAL_UNCONFIRMED"
    assert not archive.exists()
    denied=json.loads(d.cli("owner","rotate","O2","--json",ok=False))
    assert denied["error"]["code"]=="REPLACED_LOCAL_UNCONFIRMED",denied
    assert json.loads(d.cli("binding","status","APP3"))["phase"]=="COMMITTED"
    print("CONTROLLER_RETAINED",wallet,flush=True)
