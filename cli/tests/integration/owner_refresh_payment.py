"""Lose the Policy refresh reply, recover C2, renew the binding, then pay with K1."""
from contextlib import ExitStack
import json
from pathlib import Path
import subprocess
import time

from owner_keygen import secret_fd


def check_expired_refresh(d, wallet):
    args = ("mpc", "refresh", wallet, "--task", "CREATE1")
    hook = Path(__file__).with_name("drop_recovery_reply.mjs").resolve()
    original = d.env
    try:
        d.env = dict(original, NODE_OPTIONS="--import="+str(hook), DROP_PORT=str(d.ports["B"]),
                     DROP_PATH="/v1/admin/wallets/"+wallet+":refresh", DROP_STATE="UNAVAILABLE")
        first = json.loads(d.cli(*args))
    finally:
        d.env = original
    a, b = first["nodes"]
    session = first["session_id"]
    assert first["state"] == "PENDING" and a["descriptor"] and b["reason"] == "TEST_NODE_OFFLINE", first
    # New refresh grants last at most five minutes. Let the real signed window expire.
    time.sleep(301)
    retried = json.loads(d.cli(*args))
    assert retried["session_id"] == session and retried["state"] == "PENDING", retried
    assert "reason" in retried["nodes"][1], retried
    status = json.loads(d.cli("mpc", "refresh-status", wallet, session))
    left, right = status["nodes"]
    assert status["state"] == "PENDING" and left["descriptor"] == a["descriptor"] and not left["records"], status
    assert right["reason"] == "NODE_REJECTED_NOT_FOUND", right
    print("EXPIRED_REFRESH", session, left["descriptor"], retried["nodes"][1]["reason"], right["reason"], flush=True)


def refresh_and_renew(d, wallet, old_config):
    args = [d.owner, "mpc", "refresh", wallet, "--task", "CREATE1"]
    hook = Path(__file__).with_name("drop_recovery_reply.mjs").resolve()
    with ExitStack() as stack:
        fd = secret_fd(stack, d.passwords["owner"])
        lost = subprocess.run([*args, "--passphrase-fd", str(fd)], pass_fds=[fd],
                              env=dict(d.env, NODE_OPTIONS="--import="+str(hook), DROP_PORT=str(d.ports["B"]),
                                       DROP_PATH="/v1/admin/wallets/"+wallet+":refresh"), capture_output=True, timeout=60)
    assert lost.returncode == 91, lost.stderr
    started = time.monotonic()
    view = json.loads(d.cli(*args[1:]))
    session = view["session_id"]
    while view["state"] == "PENDING":
        assert time.monotonic() - started < 300, view
        time.sleep(.4)
        view = json.loads(d.cli("mpc", "refresh-status", wallet, session))
        assert view["session_id"] == session
    assert view["state"] == "COMPLETE", view
    a, b = view["nodes"]
    assert len(a["records"]) == 6 and a["records"] == b["records"]
    config = view["completed_config"]
    assert config != old_config
    expiry = str(int(time.time()*1000) + 31*86400*1000)
    renew = ("wallet", "renew-binding", wallet, "--task", "CREATE1", "--operation", "E1", "--expires-at", expiry)
    result = json.loads(d.cli(*renew))
    assert result["state"] == "COMPLETE" and result["version"] == 2 and result["config"] == config, result
    assert json.loads(d.cli(*renew))["binding_hash"] == result["binding_hash"]
    print("REFRESH", session, old_config, config, "E1", result["binding_hash"], flush=True)
    return config
