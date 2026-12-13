"""Run with WALLET_OWNER and WALLETD set to absolute paths to built executables."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import tempfile

def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]

class Deployment:
    def __init__(self, root, environment="test"):
        self.environment = environment
        self.root = Path(root)
        self.owner = os.environ["WALLET_OWNER"]
        self.walletd = os.environ["WALLETD"]
        self.env = dict(os.environ, XDG_CONFIG_HOME=root + "/config", XDG_DATA_HOME=root + "/data")
        self.passwords = {name:secrets.token_hex(16) for name in ("owner","A","B")}
        self.ports = dict(A=port(), B=port(), peer=port())

    def command(self, argv, password, option, *, ok=True, partial_status=False):
        read, write = os.pipe()
        try:
            os.write(write,password.encode())
        finally:
            os.close(write)
        try:
            result = subprocess.run([*map(str,argv),option,str(read)],env=self.env,pass_fds=[read],
                                    capture_output=True,timeout=45)
        finally:
            os.close(read)
        if partial_status and result.returncode == 2 and argv[1:3] == ["task", "status"]:
            view = json.loads(result.stdout)
            if (view.get("task_id") == argv[3] and view.get("state") == "PENDING"
                    and any(node.get("phase") == "UNCONFIRMED" for node in view.get("nodes", []))):
                return result.stdout
        if (result.returncode == 0) != ok:
            raise RuntimeError(f"{argv[:3]} unexpected exit {result.returncode}: {result.stderr.decode()[:400]} {result.stdout.decode()[:400] if argv[1:2]==['task'] else ''}")
        return result.stdout

    def cli(self, *args, ok=True, partial_status=False):
        return self.command([self.owner,*args],self.passwords["owner"],"--passphrase-fd",ok=ok,partial_status=partial_status)

    def bootstrap(self, *, local_only=False):
        with ThreadPoolExecutor(2) as workers:
            left=workers.submit(self.cli,"init")
            right=workers.submit(self.cli,"init")
            assert left.result()==right.result()==self.cli("init")
        self.initialize_node("A","local")
        if local_only:
            print("Owner re-open and A initialization passed.")
        else:
            self.initialize_node("B","policy")
            print("Owner re-open, A/B initialization, exact replays, swapped target and swapped pin passed.")

    def initialize_node(self,name,role):
        self.ports.setdefault(name,port())
        self.passwords.setdefault(name,secrets.token_hex(16))
        d=self.root/name
        d.mkdir(mode=0o700)
        tls=["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=localhost",
             "-addext","subjectAltName=IP:127.0.0.1","-keyout",str(d/"tls.key"),"-out",str(d/"tls.pem")]
        subprocess.run(tls,check=True,capture_output=True)
        os.chmod(d/"tls.key",0o600)
        config=dict(node_role=role,instance_id=name,environment=self.environment,development_mode=True,
                    data_directory=str(d/"db"),minimum_owner_credential_version=1,
                    listen_address=str(d/"run"/("agent.sock" if role=="local" else "admin.sock")),
                    owner_https_listen_address=f"127.0.0.1:{self.ports[name]}",
                    owner_https_certificate_file=str(d/"tls.pem"),owner_https_private_key_file=str(d/"tls.key"))
        if role=="backup": del config["listen_address"]
        elif role=="policy": config["peer_listen_address"]=f"127.0.0.1:{self.ports['peer']}"
        else: config["peer_endpoints"]={"B":f"https://127.0.0.1:{self.ports['peer']}"}
        (d/"config.json").write_text(json.dumps(config))
        args=["node","init-request",name,"--instance",name,"--role",role,"--environment",self.environment]
        request=self.cli(*args)
        assert self.cli(*args)==request
        (d/"init.json").write_bytes(request)
        cmd=[self.walletd,"init","--config",d/"config.json","--request"]
        if name=="B": self.command(cmd+[self.root/"A"/"init.json"],self.passwords[name],"--password-fd",ok=False)
        self.command(cmd+[d/"init.json"],self.passwords[name],"--password-fd")
        self.command(cmd+[d/"init.json"],self.passwords[name],"--password-fd")
        pin=self.command([self.walletd,"owner-pin","--config",d/"config.json"],self.passwords[name],"--password-fd")
        (d/"pin.json").write_bytes(pin)
        if role=="backup":return
        opts=["--instance",name,"--role",role,"--environment",self.environment,"--endpoint",f"https://127.0.0.1:{self.ports[name]}","--ca",d/"tls.pem"]
        if name=="B":
            other=(self.root/"A"/"pin.json")
            self.cli("node","register",name,*opts,"--pin",other,"--fingerprint",hashlib.sha256(other.read_bytes()).hexdigest(),ok=False)
        self.cli("node","register",name,*opts,"--pin",d/"pin.json","--fingerprint",hashlib.sha256(pin).hexdigest())

if __name__=="__main__":
    os.umask(0o077)
    with tempfile.TemporaryDirectory(dir="/private/tmp" if os.path.isdir("/private/tmp") else "/tmp") as root:
        Deployment(root).bootstrap()
