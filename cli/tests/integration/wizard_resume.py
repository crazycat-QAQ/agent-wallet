"""Exercise the Sepolia wizard against loopback A/B processes without Docker or a chain."""
from contextlib import ExitStack
import json
import os
from pathlib import Path
import secrets
import sqlite3
import subprocess
import sys
import tempfile
from types import SimpleNamespace
from unittest.mock import patch

from owner_bootstrap import Deployment
from owner_keygen import secret_fd, start

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "examples/docker-sepolia"))
import setup as wizard


class FixtureClients:
    def __init__(self, root, passwords, stage):
        self.root, self.passwords, self.stage = root, passwords, stage
        self.data = root/"data"

    def call(self, executable, args, inputs, partial=False, env=None):
        with ExitStack() as stack:
            fds = {flag: secret_fd(stack, self.passwords[key]) for flag, key in inputs.items()}
            cmd = [executable, *map(str, args), "--json"]
            for flag, fd in fds.items():
                cmd.extend([flag, str(fd)])
            result = subprocess.run(cmd, stdout=subprocess.PIPE, pass_fds=list(fds.values()), timeout=45, env=env)
        if result.returncode and not (partial and result.returncode == 2):
            raise wizard.CLIError(str(executable), args, result.stdout)
        return json.loads(result.stdout)

    def owner(self, *args, partial=False):
        inputs = {"--passphrase-fd": "owner"}
        if args[:2] == ("mpc", "create"):
            assert self.stage == "partial" and args[2] == "W1"
            inputs.update({"--password-a-fd": "share-a", "--password-b-fd": "share-b"})
        if args[:2] == ("task", "submit"):
            assert self.stage == "delivered" and args[2] == "CREATE1"
        if args[:2] == ("task", "status") and self.stage == "delivered":
            os._exit(91)  # both nodes received the same task, before the wizard polls it
        result = self.call(os.environ["WALLET_OWNER"], args, inputs, partial)
        if args[:2] == ("binding", "draft") and self.stage == "draft":
            os._exit(91)
        if args[:2] == ("binding", "install"):
            assert result["wallet_id"] == "W1" and result["policy_version"] == "1"
            assert result["installed_on"] == "B" and result["sync_unverified_on"] == "A"
            if self.stage == "installed":
                os._exit(91)  # Owner journal has B's receipt, wizard has not saved it
        return result

    def start_agent(self, create):
        if create:
            self.agent("agent", "init")
        return self.agent("agent", "unlock")

    def agent(self, *args):
        inputs = {"--passphrase-fd": "agent"} if args[:2] in {("agent", "init"), ("agent", "unlock")} else {}
        if args[:2] == ("agent", "prove-binding"):
            assert self.stage == "installed"  # the restarted final phase must reuse the proof
        result = self.call(os.environ["WALLET_AGENT"], args, inputs)
        if args[0] == "quota":
            chain, = result["chains"]
            assert (chain["outstanding_slots_remaining"], chain["outstanding_slots_limit"]) == (1, 1)
        return result


def addition_phase(root, stage, clients):
    mpc = stage.startswith("add-mpc")
    role, name = ("add-mpc", "trading") if mpc else ("add-hd", "savings")
    args = [str(wizard.__file__), role, "--dir", str(root), "--profile", name]
    if wizard.backup_file(root) and stage in ("add-hd-verify","add-mpc-installed"):
        args.extend(["--local-copy","no"])
    if stage == "add-mpc-installed":
        args.extend(["--wallet", "W2"])
    answers = iter((["personal"] if stage == "add-hd-verify" else []) +
                   ["eth-only", "0x" + "2"*40, "1", "INSTALL"])

    original_cli = wizard.Clients.cli

    def invoke(c, which, *args, partial=False, passphrase=None):
        # Only replace the interactive password transport. Run the installed CLIs with the
        # actual wizard arguments, including profile selection, over the disposable sockets.
        if which == "wallet-owner":
            assert not stage.endswith("-complete"), "completed wallet should not send new Owner commands"
            inputs = {"--passphrase-fd": "owner"}
            if args[:2] == ("mpc", "create"):
                assert stage == "add-mpc-installed" and args[2] == "W2"
                inputs.update({"--password-a-fd":"second-a", "--password-b-fd":"second-b"})
            if args[0] == "local" and args[1] in ("create", "backup", "verify"):
                inputs["--password-a-fd"] = "hd"
        else:
            assert args[0] == "profile" or args[:2] == ("--profile", name)
            if args[2:4] == ("agent", "prove-binding"):
                assert stage in ("add-hd", "add-mpc-installed")
            return original_cli(c, which, *args, partial=partial, passphrase=passphrase)
        reply = clients.call(c.bin/which, args, inputs, partial, c.env)
        if stage == "add-hd-verify" and args[:2] == ("local","verify"):
            os._exit(91)
        if stage == "add-mpc-installed" and args[:2] == ("binding","install"):
            assert reply["wallet_id"] == "W2" and reply["installed_on"] == "B"
            os._exit(91)
        return reply

    with patch.object(wizard.getpass, "getpass", return_value=clients.passwords[name]), \
         patch.object(wizard.Clients, "cli", invoke), patch.object(sys, "argv", args), patch.object(
        wizard, "ask", side_effect=lambda *args: next(answers)
    ):
        wizard.main()
    clients.agent("--profile", name, "agent", "lock")


def phase(root, stage):
    clients = FixtureClients(root, json.load(sys.stdin), stage)
    if stage.startswith("add-"):
        return addition_phase(root, stage, clients)
    with patch.object(wizard, "ask", return_value="yes"):
        wallet = wizard.create_wallet(clients, True, server_file=wizard.backup_file(root))
    assert wallet["wallet"] == "W1"
    if stage == "created":
        return
    answers = iter(["eth-only", "0x" + "1"*40, "1", "INSTALL"])
    wizard.ask = lambda *args: next(answers)
    wizard.bind(clients, wallet)
    clients.agent("agent", "lock")


def run(root, with_backup=False):
    d = Deployment(str(root), environment="sepolia")
    d.cli("init")
    server = None
    if with_backup:
        d.initialize_node("S","backup")
        cert = (root/"S/tls.pem").read_text()
        endpoint = "https://127.0.0.1:" + str(d.ports["S"])
        info = dict(side="S", owner=endpoint, backup=endpoint, pin=(root/"S/pin.json").read_text(),
                    ca=cert, certificate=cert)
        server = wizard.BackupServer(json.dumps(info).encode())
        wizard.remember_backup(root,server)
    for alias, role in [("A", "local"), ("B", "policy")]:
        d.initialize_node(alias, role)
        path = root / alias / "config.json"
        cfg = wizard.load(path)
        profile = wizard.example("walletd-" + alias.lower())["evm_rpc_profiles"][0]
        profile.update(endpoint="http://127.0.0.1:9", allow_loopback_http=True)
        cfg["evm_rpc_profiles"] = [profile]
        if server:
            server.configure(cfg)
        if alias == "A":
            cfg["evm_preparation"] = {"max_outstanding": 1}
        wizard.save(path, cfg, replace=True)
    passwords = dict(d.passwords)
    passwords.update({k: secrets.token_hex(20) for k in [
        "share-a", "share-b", "agent", "second-a", "second-b", "hd", "savings", "trading"]})
    def enter(stage, expected=0):
        result = subprocess.run([sys.executable, "-B", __file__, str(root), stage], input=json.dumps(passwords),
                              text=True, env=d.env, timeout=180)
        assert result.returncode == expected, (stage, result.returncode)
    with ExitStack() as stack:
        # Intermediate phases intentionally exit with the detached signer running.
        stack.callback(subprocess.run, [d.env["WALLET_AGENT"],"agent","lock","--json"],
                       env=d.env, capture_output=True, timeout=10)
        for name in ("savings", "trading", "personal"):
            stack.callback(subprocess.run, [d.env["WALLET_AGENT"],"--profile",name,"agent","lock","--json"],
                           env=d.env, capture_output=True, timeout=10)
        if server:
            start(d, "S", stack)
        start(d, "A", stack)
        client = SimpleNamespace(config=Path(d.env["XDG_CONFIG_HOME"]), root=root)
        with patch.object(wizard, "ask", side_effect=["socket", str(root / "A/run/agent.sock")]), patch.object(
            wizard, "rpc_url", return_value="http://127.0.0.1:9"
        ):
            wizard.configure_agent(client, None, None)
        enter("partial", 92)
        assert wizard.load(root / "create-submitted.json") == {"task": "CREATE1", "delivery": "unconfirmed"}
        start(d, "B", stack)
        enter("delivered", 91)
        assert wizard.load(root / "create-submitted.json") == {"task": "CREATE1", "delivery": "acknowledged"}
        enter("created")
        view = json.loads(d.cli("task", "status", "CREATE1"))
        assert view["state"] == "CREATE_COMMITTED" and view["nodes"][0]["commit"]["session"] == view["nodes"][1]["commit"]["session"]
        enter("draft", 91)
        application = wizard.load(root / "application.json")
        enter("installed", 91)
        assert wizard.load(root / "install-attempt.json") == application and not (root / "installed.json").exists()
        enter("resumed")
        receipt = wizard.load(root / "installed.json")
        assert wizard.load(root / "application.json") == application and receipt["state"] == "POLICY_INSTALLED"
        print("CREATE1 committed on A/B; original binding application resumed and W1 v1 quota read from A.")
        binaries = root/"clients/node_modules/.bin"
        binaries.mkdir(parents=True)
        for which, variable in [("wallet-cli","WALLET_AGENT"), ("wallet-owner","WALLET_OWNER")]:
            (binaries/which).symlink_to(d.env[variable])
        wizard.save(root/"cleanup-clients.json", {"data":d.env["XDG_DATA_HOME"],"config":d.env["XDG_CONFIG_HOME"]})
        for side in ("A","B"):
            wizard.save(root/"registered"/side/"pin.json", (root/side/"pin.json").read_bytes())
        original = {p:p.read_bytes() for p in root.glob("*.json")}
        hd, mpc = root/"wallets/savings", root/"wallets/trading"
        enter("add-hd-verify", 91)
        assert (hd/"local-backup-input.json").exists() and not (hd/"wallet.json").exists()
        enter("add-hd")
        local = wizard.load(hd/"wallet.json")
        active = wizard.load(hd/"installed.json")["wallet"]
        assert active["wallet_id"] == local["wallet"] and active["state"] == "ACTIVE" and not local["mpc"]
        enter("add-mpc-installed", 91)
        app = wizard.load(mpc/"application.json")
        assert not (mpc/"installed.json").exists()
        enter("add-mpc")
        assert wizard.load(mpc/"installed.json")["wallet_id"] == "W2" and wizard.load(mpc/"application.json") == app
        enter("add-hd-complete")
        enter("add-mpc-complete")
        cli = FixtureClients(root, passwords, "check")
        for name, secret, wid in (("personal","agent","W1"), ("savings","savings",local["wallet"]), ("trading","trading","W2")):
            def agent(*args, inputs=None):
                return cli.call(d.env["WALLET_AGENT"], ["--profile",name,*args], inputs or {}, env=d.env)
            agent("agent","unlock",inputs={"--passphrase-fd":secret})
            wallet, = agent("wallet","list")["wallets"]
            assert wallet["wallet_id"] == wid and wallet["policy_version"] == "1"
            agent("agent","lock")
        assert all(path.read_bytes() == raw for path,raw in original.items())
        specs = [wizard.load(p) for p in (root/"W1.policy.json", hd/"policy.json", mpc/"policy.json")]
        for field in ("keyRef","agentID","agentPublicKey"):
            assert len({s[field] for s in specs}) == 3
        print("W1 preserved; additional Local HD and MPC wallets verified with three distinct identities.")
        if server:
            db, = [p for p in (root/"S/db").iterdir() if p.is_file() and p.read_bytes()[:16] == b"SQLite format 3\0"]
            with sqlite3.connect(db.as_uri()+"?mode=ro",uri=True) as con:
                rows = [json.loads(r[0])["Object"] for r in con.execute("SELECT receipt FROM backup_objects")]
                assert con.execute("SELECT count(*) FROM backup_writers").fetchone()[0] == 5
                assert con.execute("SELECT count(*) FROM backup_read_audit").fetchone()[0] >= 5
            assert len(rows) == 5
            assert {(obj["Namespace"]["Source"],obj["Namespace"]["Wallet"]) for obj in rows} == {
                ("A","W1"),("B","W1"),("A","W2"),("B","W2"),("A",local["wallet"])}
            for obj in rows:
                source, digest = obj["Namespace"]["Source"], obj["Package"]
                local_file = root/source/"db.recovery-packages"/digest
                data = (root/"S/db.recovery-packages"/digest).read_bytes()
                assert data
                if obj["Namespace"]["Wallet"] == "W1":
                    assert data == local_file.read_bytes()
                else:
                    assert not local_file.exists(), "S-only backup created a local recovery file"
            print("Verified S grants and readbacks, both W1 copies and three S-only recovery packages.")


if __name__ == "__main__":
    os.umask(0o077)
    if len(sys.argv) == 3:
        try:
            phase(Path(sys.argv[1]), sys.argv[2])
        except RuntimeError as exc:
            if sys.argv[2] == "partial" and "Key generation acceptance is unconfirmed on B." in str(exc):
                sys.exit(92)
            raise
    else:
        with tempfile.TemporaryDirectory(dir="/private/tmp" if sys.platform == "darwin" else "/tmp") as root:
            run(Path(root), "--with-backup" in sys.argv)
