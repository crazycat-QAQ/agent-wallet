"""Race two approved proposals for one Agent through the installed Owner CLI."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing
import json
import sqlite3
import subprocess
import threading

from owner_keygen import authorize, finish, secret_fd


def exercise(d, call, first, installation, spec, config):
    authorize(d, "create", "W2", "CREATE2")
    second = finish(d, "CREATE2", "CREATE_COMMITTED")
    spec_path, manifest = d.root/"w2-spec.json", d.root/"w2.b64"
    spec_path.write_text(json.dumps(dict(spec, keyRef=second["key_ref"])))
    d.cli("policy","compile","W2","--local","A","--spec",spec_path,"--manifest",manifest)
    d.cli("binding","draft","APP2","--local","A","--policy","B","--wallet","W2","--manifest",manifest)
    selection = json.loads(config.read_text())
    del selection["expectedWalletId"]
    config.write_text(json.dumps(selection))
    call("agent","prove-binding","--application","APP2","--environment","test","--instance","A","--wallet","W2")
    if installation:
        d.cli("binding","prepare","APP1",*installation)
    apps = {"APP1":first, "APP2":"W2"}
    for app in apps:
        assert json.loads(d.cli("binding","read",app))["state"] == "PROVED"
    barrier = threading.Barrier(2)

    def install(app, synchronize=False):
        with ExitStack() as stack:
            fd = secret_fd(stack,d.passwords["owner"])
            if synchronize:
                barrier.wait(timeout=15)
            p = subprocess.run([d.owner,"binding","install",app,"--passphrase-fd",str(fd)], env=d.env,
                               pass_fds=[fd], capture_output=True, timeout=45)
        return p.returncode, json.loads(p.stdout) if p.stdout else p.stderr.decode().strip()

    with ThreadPoolExecutor(2) as pool:
        replies = dict(zip(apps,pool.map(lambda app: install(app,True),apps)))
    winner, = [app for app, (code, _) in replies.items() if code == 0]
    loser, = [app for app in apps if app != winner]
    # The two Owner processes may first contend for the same A command sequence.
    # Finish that original proposal once the winning command has its receipt.
    code, reason = install(loser)
    assert (code, reason) == (1, "NODE_REJECTED_BINDING_CONFLICT"), (loser, reason)
    discovered, = call("wallet","list")["wallets"]
    assert discovered["wallet_id"] == apps[winner]
    code, receipt = install(winner)
    assert code == 0 and receipt == replies[winner][1]
    for side in ("A", "B"):
        path = d.root/side/"db"/"walletd.db"
        with closing(sqlite3.connect(path.as_uri()+"?mode=ro", uri=True)) as db:
            if side == "A":
                owners = db.execute("SELECT wallet_id FROM agent_wallet_claims WHERE public_key=?",
                                    [bytes.fromhex(spec["agentPublicKey"])]).fetchall()
                assert owners == [(apps[winner],)], owners
            else:
                policies = db.execute("SELECT record_id FROM peer_records WHERE kind='POLICY'").fetchall()
                expected = [] if installation and winner == "APP1" else [(apps[winner],)]
                assert policies == expected, policies
    print("COMPETING", first, "W2", winner, apps[winner], discovered["binding_version"], reason, flush=True)
