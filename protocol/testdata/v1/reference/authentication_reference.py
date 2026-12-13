"""Independent SHA-256 ProofHash v1 expectations over existing public vectors.

The input envelopes were built by independent Python CBOR + OpenSSL in chapter
4 item 4. This script never invokes Go, signs messages or edits old vectors.
Default checks; --write explicitly creates the new reviewed expectations.
"""
import argparse
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SOURCE = ROOT / "ed25519_v1.json"
DEST = ROOT / "authenticated_proofs_v1.json"
DOMAINS = {
    "agent": "agent-wallet/agent-request/v1",
    "owner": "agent-wallet/owner-command/v1",
    "recovery": "agent-wallet/recovery-command/v1",
    "peer": "agent-wallet/device-envelope/v1",
}


def build():
    vectors = []
    for item in json.loads(SOURCE.read_text())["messages"]:
        domain = DOMAINS[item["kind"]]
        payload = (b"agent-wallet/authenticated-proof/v1\x00" + domain.encode("ascii")
                   + b"\x00" + bytes.fromhex(item["signedCborHex"]))
        vectors.append({"name": item["name"], "kind": item["kind"],
                        "proofHashHex": hashlib.sha256(payload).hexdigest()})
    assert len(vectors) == 14
    return {"formatVersion": 1,
            "hashRule": "SHA-256(ASCII(agent-wallet/authenticated-proof/v1) || NUL || ASCII(messageDomain) || NUL || CanonicalCBOR(SignedEnvelope))",
            "vectors": vectors}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    expected = build()
    if args.write:
        DEST.write_text(json.dumps(expected, indent=2) + "\n")
    else:
        assert json.loads(DEST.read_text()) == expected, "ProofHash v1 changed"
    print("14 independent authenticated ProofHash vectors verified")
