#!/usr/bin/env python3
"""Independent hashlib answers for internal replay bindings (no Go/CBOR/signing)."""
import argparse
import hashlib
import json
from pathlib import Path


def digest(parts, tail=b""):
    return hashlib.sha256(b"".join(x.encode("ascii") + b"\0" for x in parts) + tail).hexdigest()


def vector(name, kind, principal, credential, subject_wallet, domain, resource_kind, wallet):
    v = dict(name=name, instance="instance-1", kind=kind, principal=principal,
             credential=credential, subjectWallet=subject_wallet, domain=domain,
             environment="test", resourceKind=resource_kind, wallet=wallet,
             bodyType="wallet.read.v1", bodyHash="01" + "00" * 31, requestId="request-1")
    v["caller"] = "replay-v1-" + digest([
        "agent-wallet/replay-caller/v1", v["instance"], subject_wallet, kind,
        principal, str(credential), domain])
    v["requestHash"] = digest([
        "agent-wallet/replay-request/v1", domain, v["environment"], resource_kind,
        v["instance"], wallet, v["bodyType"], v["requestId"]], bytes.fromhex(v["bodyHash"]))
    return v


vectors = [
    vector("agent", "agent", "agent-a", 1, "a", "agent-wallet/agent-request/v1", "wallet", "a"),
    vector("owner", "owner", "instance-1", 1, "", "agent-wallet/owner-command/v1", "instance", ""),
    vector("recovery", "owner", "instance-1", 1, "", "agent-wallet/recovery-command/v1", "wallet", "a"),
    vector("peer", "device", "device-a", 1, "", "agent-wallet/device-envelope/v1", "wallet", "a"),
    vector("agent-generation-2", "agent", "agent-a", 2, "a", "agent-wallet/agent-request/v1", "wallet", "a"),
    vector("agent-wallet-b", "agent", "agent-a", 1, "b", "agent-wallet/agent-request/v1", "wallet", "b"),
]
expected = {"version": 1, "vectors": vectors}
path = Path(__file__).resolve().parent.parent / "replay_bindings_v1.json"
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--write", action="store_true")
args = parser.parse_args()
if args.write:
    path.write_text(json.dumps(expected, indent=2) + "\n")
else:
    assert json.loads(path.read_text()) == expected, "replay binding vector mismatch"
    print("verified 6 independent replay binding vectors")
