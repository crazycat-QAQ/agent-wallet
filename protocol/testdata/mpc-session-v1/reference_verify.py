"""Check a frozen descriptor using the independent public CBOR reference."""
import hashlib
import json
import pathlib
import runpy
import struct

root = pathlib.Path(__file__).resolve().parent
ref = runpy.run_path(str(root.parent / "mpc-envelope-v1/reference_verify.py"))

def build():
    vectors = json.loads((root.parent / "mpc-envelope-v1/vectors.json").read_text())["vectors"]
    h = ref["public"](vectors[0]["input"])
    parts = []
    for i in range(2):
        sender = ref["public"](vectors[i]["input"])[4]
        pub = bytes.fromhex(ref["ref"]["KEYS"][i]["publicKeyHex"])
        device = {1: sender[1], 2: sender[2], 3: sender[4], 4: pub, 5: sender[5], 6: sender[6]}
        parts.append({1: device, 2: sender[3]})
    domain = "agent-wallet/mpc-session-descriptor/v1"
    raw = ref["cbor"]({1: domain, 2: 1, 3: h[3], 4: parts[0], 5: parts[1], 6: "local-a", 7: h[11], 8: h[12]})
    return {"wire": raw.hex(), "hash": hashlib.sha256(domain.encode() + bytes(1) + raw).hexdigest()}

def build_retry():
    previous = bytes.fromhex("aa" * 32)
    successor = bytes.fromhex("bb" * 32)
    descriptor = bytes.fromhex("cc" * 32)
    intent = previous + successor + descriptor + struct.pack(">QQ", 100000, 200000) + b"create-1"
    nomination = previous + successor + descriptor + b"create-1"
    proposal = hashlib.sha256(b"agent-wallet/keygen-retirement/v1\0" + nomination).hexdigest()
    digest = hashlib.sha256(b"agent-wallet/keygen-reauthorize/v1\0" + intent).hexdigest()
    domain = "agent-wallet/peer-control/v1"
    command = ref["cbor"]({1: domain, 2: 1, 3: "keygen.reauthorize", 4: "test", 5: "local-a",
                           6: "dd" * 32, 7: "owner-retry", 8: "wallet-1", 9: 1, 10: "", 11: intent, 12: b""})
    return {"nomination": nomination.hex(), "nomination_hash": proposal, "intent": intent.hex(), "intent_hash": digest, "command": command.hex(),
            "command_hash": hashlib.sha256(domain.encode() + b"\0" + command).hexdigest()}

if __name__ == "__main__":
    assert json.loads((root / "descriptor.json").read_text()) == build()
    assert json.loads((root / "keygen-retry.json").read_text()) == build_retry()
    print("Verified MPC session descriptor and Owner retry intent v1")
