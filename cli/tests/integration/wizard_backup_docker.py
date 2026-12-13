"""Opt-in Docker exercise using a prebuilt setup image and a disposable deployment."""
from contextlib import ExitStack
from copy import copy
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
from unittest.mock import patch

from owner_bootstrap import port
from wizard_resume import FixtureClients, wizard


class DockerClients(wizard.Clients):
    def cli(self, which, *args, partial=False, passphrase=None):
        if which == "wallet-owner":
            inputs = {"--passphrase-fd":"owner"}
            if args[:2] == ("mpc","create"):
                inputs.update({"--password-a-fd":"a", "--password-b-fd":"b"})
            if args[0] == "local" and args[1] in ("create","backup","verify"):
                inputs["--password-a-fd"] = "a"
            if args[0] == "recovery-keys":
                inputs["--archive-fd"] = "archive"
        else:
            # Only chain-dependent probes are skipped. The deployment never sends a transaction.
            if args[:2] == ("config","check"):
                return {}
            return super().cli(which, *args, partial=partial, passphrase=passphrase)
        return self.fixture.call(self.bin/which,args,inputs,partial,self.env)


def docker(*args):
    return subprocess.check_output(["docker", *args],text=True,timeout=45).strip()


def cleanup(prefix):
    # Remove only the labelled objects owned by this random temporary directory.
    label = "walletd.sepolia.deployment=" + prefix
    for cid in docker("ps","-aq","--filter","label="+label).splitlines():
        docker("rm","-f",cid)
    for vol in docker("volume","ls","-q","--filter","label="+label).splitlines():
        docker("volume","rm",vol)
    for net in docker("network","ls","-q","--filter","label="+label).splitlines():
        docker("network","rm",net)


def run(root,mode):
    prefix = wizard.resource_name(root)
    image = os.environ["WALLET_BACKUP_DOCKER_IMAGE"]
    docker("image","inspect",image,"--format","{{.Id}}")
    assert prefix not in docker("ps","-a","--format","{{.Names}}")
    assert prefix not in docker("network","ls","--format","{{.Name}}")
    assert prefix not in docker("volume","ls","-q")
    clients = root/"clients/node_modules/.bin"
    clients.mkdir(parents=True)
    for app, env in [("wallet-cli","WALLET_AGENT"),("wallet-owner","WALLET_OWNER")]:
        (clients/app).symlink_to(Path(os.environ[env]).resolve())
    wizard.save(root/"cleanup-clients.json",dict(config=str(root/"config"),data=str(root/"data")))
    passwords = {key:secrets.token_hex(24) for key in ("owner","a","b","agent","instance","archive")}
    c = DockerClients(root,existing=True)
    c.fixture = FixtureClients(root,passwords,"docker")
    archive = root/"offline.bin"
    def enter(role,*args):
        with patch.object(sys,"argv",[str(wizard.__file__),role,"--dir",str(root),*args]):
            wizard.main()
    def check_archive(count):
        result = c.owner("recovery-keys","check","--archive",archive)
        assert result["count"] == count and not result["not_in_archive"] and not result["missing_locally"]
    def compare(side,digest):
        path=wizard.RECOVERY_DIR+"/"+digest
        assert docker("exec",prefix+"-"+side.lower(),"sha256sum",path)==docker("exec",prefix+"-s","sha256sum",path)
    check = wizard.node_check
    def node_check(name):
        if name.endswith("-s"):
            return check(name)
        wizard.check_recovery_mount(name)
        conf = json.loads(docker("exec",name,"cat","/etc/walletd/config.json"))
        assert conf == wizard.load(root/name[-1].upper()/"config.json")
    def answer(label,default=None):
        if label.endswith(" port"):
            return str(port())
        if "RESTART" in label:
            return "RESTART "+label[-1]
        if "recipient address" in label:
            return "0x"+"1"*40
        if "INSTALL" in label:
            return "INSTALL"
        assert default, label
        return default
    with ExitStack() as stack:
        stack.callback(cleanup,prefix)
        stack.enter_context(patch.object(wizard,"IMAGE",image))
        stack.enter_context(patch.object(wizard,"node_check",node_check))
        stack.enter_context(patch.object(wizard,"ask",answer))
        stack.enter_context(patch.object(wizard,"rpc_url",return_value="https://sepolia.example.invalid"))
        stack.enter_context(patch.object(wizard.getpass, "getpass", side_effect=lambda label:
                            passwords["agent" if "Agent" in label else "instance"]))
        stack.enter_context(patch.object(wizard,"build_images"))
        stack.enter_context(patch.object(wizard,"install_agent_launcher"))
        stack.enter_context(patch.object(wizard,"Clients",return_value=c))
        stack.callback(subprocess.run,[c.bin/"wallet-cli","agent","lock","--json"],env=c.env,capture_output=True)
        if mode=="local-hd":
            enter(mode,"--with-backup","--recovery-archive",str(archive))
            first=wizard.load(root/"wallet.json")
            assert not first["mpc"] and not (root/"B").exists()
            assert wizard.load(root/"installed.json")["wallet"]["state"]=="ACTIVE"
            compare("A",first["installation"][-1])
            check_archive(1)
            print("Docker Local HD initialized with S, matching encrypted copies and one offline key.")
            return
        enter(mode)
        original = {p:p.read_bytes() for p in (root/"wallet.json",root/"installed.json",root/"W1.policy.json")}
        enter("add-backup","--recovery-archive",str(archive))
        check_archive(2)
        assert all(path.read_bytes()==raw for path,raw in original.items())
        assert c.owner("task","status","CREATE1")["state"] == "CREATE_COMMITTED"
        other = copy(c)
        other.root=root/"wallets/trading"
        req = secrets.token_hex(16)
        wallet = wizard.create_wallet(other,True,wallet_id="W2",request_id=req,server_file=wizard.backup_file(root),local_copy="yes")
        assert wallet["wallet"]=="W2"
        before = (root/"S/connection.json").read_bytes()
        enter("restart-s")
        assert (root/"S/connection.json").read_bytes()==before
        server = wizard.BackupServer(before)
        for node in c.owner("task","status","CREATE-"+req)["nodes"]:
            server.register(c,wizard.backup_file(root),node["alias"],"W2","W2")
            compare(node["alias"],node["commit"]["backup"])
        print("Docker S attached and restarted, original W1 preserved, W2 verified at both destinations.")


if __name__ == "__main__":
    os.umask(0o077)
    for mode in ("local-mpc","local-hd"):
        with tempfile.TemporaryDirectory() as root:
            run(Path(root).resolve(),mode)
