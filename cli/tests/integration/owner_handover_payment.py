"""Rotate the real W1 protectors and hand control to a new Owner before paying R9."""
import hashlib
import json
from contextlib import ExitStack
from pathlib import Path
import secrets
import subprocess

from owner_keygen import secret_fd, start


def invoke(argv, env, inputs=(), expected=0):
    with ExitStack() as stack:
        args = list(argv)
        fds = []
        for option, value in inputs:
            fd = secret_fd(stack, value)
            fds.append(fd)
            args.extend([option, str(fd)])
        p = subprocess.run(args, env=env, pass_fds=fds, stdin=subprocess.DEVNULL,
                           capture_output=True, timeout=60)
    assert p.returncode == expected, (argv[:3], p.returncode, p.stderr.decode()[:400])
    if expected == 1:
        return p.stderr.decode().strip()
    return json.loads(p.stdout) if p.stdout else None


def exercise(d, nodes, policy_node, mode, wallet, local_password):
    sides = ("A", "B") if mode == "mpc" else ("A",)
    owner_pass = ("--passphrase-fd", d.passwords["owner"])
    migration = ("--migration-fd", secrets.token_hex(24))
    archive = d.root / "handover.bin"
    hook = Path(__file__).with_name("drop_payment_reply.mjs").resolve()
    versions = {}
    for side in sides:
        prior = d.passwords[(wallet, side.lower())] if mode == "mpc" else local_password
        new = secrets.token_hex(24)
        args = [d.owner, "wallet", "change-password", wallet, "--node", side, "--operation", "change-" + side]
        if mode == "mpc":
            args.append("--remember" if side == "A" else "--once")
        env = d.env
        if side == "B":
            env = dict(env, NODE_OPTIONS="--import=" + str(hook), DROP_PAYMENT_REPLY=":change-protector")
        change = invoke(args, env, [owner_pass, ("--old-password-fd", prior), ("--new-password-fd", new)],
                        expected=91 if side == "B" else 0)
        if change:
            assert change["result"]["applied_version"] == "2"
        if mode == "mpc":
            d.passwords[(wallet, side.lower())] = new
            if side == "A":
                # Only A has rotated. B still grants a new lease with its original password.
                unchanged = invoke([d.owner, "wallet", "unlock", wallet, "--node", "B", "--operation", "B-before-change"],
                                   d.env, [owner_pass, ("--password-b-fd", d.passwords[(wallet, "b")])])
                assert unchanged["state"] == "LEASE_ISSUED"
        else:
            local_password = new

    exported = invoke([d.owner, "handover", "export", "--archive", archive], d.env, [owner_pass, migration])
    assert exported["digest"] == hashlib.sha256(archive.read_bytes()).hexdigest()
    assert invoke([d.owner, "handover", "check"], d.env, [owner_pass], expected=1) == "OLD_OWNER_STOPPED"
    d.env = dict(d.env, XDG_CONFIG_HOME=str(d.root/"new-config"), XDG_DATA_HOME=str(d.root/"new-data"))
    imported = invoke([d.owner, "handover", "import", "--archive", archive], d.env, [owner_pass, migration])
    assert imported["state"] == "IMPORTED" and set(imported["nodes"]) == set(sides)
    if mode == "mpc":
        policy_node.close()
        partial = invoke([d.owner, "handover", "check"], d.env, [owner_pass], expected=2)
        assert {n["alias"]: n["state"] for n in partial["nodes"]} == {"A":"VERIFIED", "B":"UNCONFIRMED"}
    nodes.close()
    for side in sides:
        cfg = d.root/side/"config.json"
        fresh = secrets.token_hex(24)
        op = "instance-" + side
        change = invoke([d.walletd, "change-instance-password", "--config", cfg, "--operation", op], d.env,
                        [("--old-password-fd", d.passwords[side]), ("--new-password-fd", fresh)])
        assert change["applied_version"] == 2 and change["operation_id"] == op
        d.passwords[side] = fresh
        for _ in range(2):
            cleaned = invoke([d.walletd, "clean-storage", "--config", cfg], d.env)
            assert cleaned == {"instance_id":side, "cleanup":"COMPLETE"}
        assert all(p.stat().st_size == 0 for p in (d.root/side/"db").rglob("*-wal"))
        receipt = invoke([d.walletd, "instance-password-status", "--config", cfg, "--operation", op], d.env)
        assert receipt["cleanup"] == "COMPLETE" and receipt["applied_version"] == 2
        # nodes.close() also detached B's stack. Keep the restarted Policy
        # process independently stoppable for the post-payment offline check.
        start(d, side, nodes.enter_context(policy_node) if side == "B" else nodes)
    ready = json.loads(d.cli("handover", "check"))
    assert ready["state"] == "READY" and all(n["state"] == "VERIFIED" for n in ready["nodes"])
    for side in sides:
        op = "change-" + side
        result = json.loads(d.cli("wallet", "password-status", wallet, "--node", side, "--operation", op))["result"]
        assert result["applied_version"] == result["current_version"] == "2" and result["cleanup"] == "COMPLETE"
        versions[side] = result
        if mode == "mpc":
            args = [d.owner, "wallet", "unlock", wallet, "--node", side, "--operation", "migrated-" + side]
            if side == "A":
                assert invoke(args, d.env, [owner_pass])["state"] == "LEASE_ISSUED"
            else:
                assert invoke(args, d.env, [owner_pass], expected=1) == "UNLOCK_REQUIRED"
        else:
            current = json.loads(d.cli("local","show","migrated-view","--local","A","--wallet",wallet))["wallet"]
            args = [d.owner,"local","unlock","migrated-A","--local","A","--wallet",wallet,
                    "--wallet-version",str(current["version"]),"--seconds","60"]
            assert invoke(args, d.env, [owner_pass], expected=1) == "UNLOCK_REQUIRED"
    print("HANDOVER", mode, json.dumps(dict(digest=exported["digest"], nodes=ready["nodes"],
                                            wallet_receipts=versions)), flush=True)
    return local_password
