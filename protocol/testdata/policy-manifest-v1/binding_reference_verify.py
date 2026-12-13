"""Read-only independent Agent possession vectors for Policy Manifest binding.
Only published RFC 8032 test keys; existing Manifest/identity vectors unchanged.
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("policy_reference", HERE / "reference_verify.py")
policy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(policy)
SESSION = "policy-agent-binding-v1"


def build():
    corpus = json.loads((HERE / "vectors.json").read_text())
    vectors = []
    reference = policy.reference
    with tempfile.TemporaryDirectory(prefix="walletd-public-binding-") as tmp:
        key = Path(tmp) / "rfc8032-agent.der"
        key.write_bytes(bytes.fromhex("302e020100300506032b657004220420" + reference.KEYS[1]["seedHex"]))
        message = Path(tmp) / "message.bin"
        for v in corpus["vectors"]:
            if v["name"] not in ("all-three-operations", "successor", "integer-boundaries"):
                continue
            fields, _ = policy.wire(v["input"])
            digest = hashlib.sha256(policy.DOMAIN + policy.encode(fields)).hexdigest()
            assert digest == v["hashHex"]
            i = v["input"]
            issued, expiry = int(i["notBefore"]) + 1000, int(i["notBefore"]) + 61000
            envelope = {"header": {
                "apiVersion": "1", "domain": reference.cbor.DOMAINS["agent"], "environment": i["environment"],
                "resource": {"kind": "wallet", "instanceId": i["instance"], "walletId": i["wallet"]},
                "algorithm": "ed25519", "keyIdHex": policy.key_id(reference.KEYS[1]["publicKeyHex"]).hex(),
                "credentialVersion": i["agentVersion"], "bodyType": "agent.binding.v1", "bodyHashHex": digest},
                "agentId": i["agentID"], "replay": {"messageId": digest, "sessionId": SESSION, "sequence": "1", "issuedAt": str(issued), "expiry": str(expiry)},
                "request": {"requestId": digest, "idempotencyKey": SESSION}}
            wire = reference.cbor.message_map("agent", envelope)
            encoded = reference.cbor.cbor(wire)
            signing_hash = hashlib.sha256(reference.cbor.DOMAINS["agent"].encode() + encoded).digest()
            message.write_bytes(signing_hash)
            signature = reference.run("pkeyutl", "-sign", "-rawin", "-inkey", key, "-keyform", "DER", "-in", message)
            vectors.append({"manifest": v["name"], "issuedAt": str(issued), "expiry": str(expiry), "messageCborHex": encoded.hex(),
                            "signingHashHex": signing_hash.hex(), "signatureHex": signature.hex(), "signedCborHex": reference.cbor.cbor({1: wire, 2: signature}).hex()})
    return {"schema": "agent-wallet/policy-agent-possession-v1", "source": "Existing Python identity CBOR + independent binding fields/SHA256 + OpenSSL Ed25519", "vectors": vectors}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    expected = build()
    target = HERE / "binding_proofs.json"
    if args.write:
        target.write_text(json.dumps(expected, indent=2) + "\n")
    else:
        assert json.loads(target.read_text()) == expected, "Binding proof vectors changed; investigate instead of regenerating."
    print(f"{'Wrote' if args.write else 'Verified'} {len(expected['vectors'])} independent Agent binding proofs.")
