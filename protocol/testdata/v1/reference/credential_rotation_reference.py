#!/usr/bin/env python3
"""Independent CBOR/SHA256 and OpenSSL Ed25519 rotation answers; test keys only."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile


def head(major, n):
    if n < 24:
        return bytes([(major << 5) | n])
    for limit, width, tag in [(256, 1, 24), (65536, 2, 25), (2**32, 4, 26), (2**64, 8, 27)]:
        if n < limit:
            return bytes([(major << 5) | tag]) + n.to_bytes(width, "big")
    raise ValueError("integer overflow")


def cbor(v):
    if isinstance(v, int):
        return head(0, v)
    if isinstance(v, bytes):
        return head(2, len(v)) + v
    if isinstance(v, str):
        raw = v.encode("utf-8")
        return head(3, len(raw)) + raw
    if isinstance(v, list):
        return head(4, len(v)) + b"".join(cbor(x) for x in v)
    if isinstance(v, dict):
        pairs = [(cbor(k), cbor(x)) for k, x in v.items()]
        pairs.sort(key=lambda pair: (len(pair[0]), pair[0]))
        return head(5, len(pairs)) + b"".join(k + x for k, x in pairs)
    raise TypeError(type(v))


old = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
new = bytes.fromhex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
owner = {1: 1, 2: "instance-1", 3: "rotate-1", 4: 2, 5: 3, 6: 3, 7: new}
agent = {1: 1, 2: "instance-1", 3: "a", 4: "rotate-1", 5: "agent-a", 6: 2, 7: 3, 8: 5, 9: 3, 10: 6, 11: new, 12: ["transaction.prepare", "wallet.read"]}
device = {1: 1, 2: "instance-1", 3: "rotate-1", 4: "device-a", 5: 2, 6: 3, 7: 3}
statement = {1: 1, 2: device, 3: old, 4: new, 5: bytes([0x33]) * 32}
resolution = {1: 1, 2: "instance-1", 3: "resolve-1", 4: "a", 5: "rotate-1", 6: "agent", 7: bytes([0x44]) * 32}
vectors = []
for name, domain, body in [
    ("owner", "agent-wallet/owner-rotation-body/v1", owner),
    ("agent", "agent-wallet/agent-rotation-body/v1", agent),
    ("device", "agent-wallet/device-rotation-body/v1", device),
    ("statement", "agent-wallet/device-rotation-statement/v1", statement),
    ("resolution", "agent-wallet/rotation-resolution-body/v1", resolution),
]:
    wire = cbor(body)
    vectors.append(dict(name=name, domain=domain, cborHex=wire.hex(), hashHex=hashlib.sha256(domain.encode("ascii") + wire).hexdigest()))

# Public RFC 8032 fixture seeds, NEVER production identity material.
seeds = ["9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb"]
with tempfile.TemporaryDirectory(prefix="walletd-rotation-vector-") as tmp:
    root = Path(tmp)
    message = root / "digest.bin"
    message.write_bytes(bytes.fromhex(vectors[3]["hashHex"]))
    signatures = []
    for seed in seeds:
        key = root / "fixture.der"
        key.write_bytes(bytes.fromhex("302e020100300506032b657004220420" + seed))
        signatures.append(subprocess.run(["openssl", "pkeyutl", "-sign", "-rawin", "-keyform", "DER", "-inkey", str(key), "-in", str(message)], check=True, capture_output=True).stdout.hex())
vectors[3]["previousSignatureHex"], vectors[3]["signatureHex"] = signatures
expected = {"version": 1, "vectors": vectors}
path = Path(__file__).resolve().parent.parent / "credential_rotation_v1.json"
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--write", action="store_true")
args = parser.parse_args()
if args.write:
    path.write_text(json.dumps(expected, indent=2) + "\n")
else:
    assert json.loads(path.read_text()) == expected, "rotation vectors differ"
    print("verified 5 independent rotation CBOR/hash vectors and 2 OpenSSL signatures")
