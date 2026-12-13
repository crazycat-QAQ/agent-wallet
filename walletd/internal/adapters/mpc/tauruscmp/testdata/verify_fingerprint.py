"""Independent public Config v1 fingerprint. Uses existing test-only curve math."""
import hashlib
import json
import runpy
from pathlib import Path

HERE = Path(__file__).resolve().parent
curve = runpy.run_path(str(HERE.parents[2] / "localhd/testdata/secp256k1/reference_verify.py"))


def compute():
    def point(scalar):
        return curve["compressed"](curve["mul"](scalar))

    def field(text):
        raw = text.encode("ascii")
        return len(raw).to_bytes(2, "big") + raw

    root = point(7)
    chain = hashlib.sha256(bytes([0x22]) * 32).digest()
    data = bytearray(b"agent-wallet/cmp-common-config/v1\0")
    data += field("mpc/taurus-cmp/v1") + field("secp256k1")
    data += bytes([1, 2]) + root + chain + bytes([0x11]) * 32
    pairs = json.loads((HERE / "public-primes.json").read_text())["pairs"]
    for i, (role, party) in enumerate([("local", "party-a"), ("policy", "party-b")]):
        data += field(role) + field(party) + field(party)
        x = int.from_bytes(party.encode("ascii"), "big")
        data += point(7 + 3*x) + point(91+i)
        n = int(pairs[i][0], 16) * int(pairs[i][1], 16)
        for value in (n, 4, 16):
            data += value.to_bytes(256, "big")
    return {"root": root.hex(), "chain": chain.hex(), "id": hashlib.sha256(data).hexdigest()}


if __name__ == "__main__":
    assert compute() == json.loads((HERE / "fingerprint.json").read_text())
    print("Verified common Config v1 using both public test shares")
