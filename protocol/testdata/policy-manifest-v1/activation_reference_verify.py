"""Independent policy activation/resolution body and Owner proof vectors.
Read-only by default. Uses published RFC 8032 fixtures, Python CBOR/SHA256 and
OpenSSL; does not invoke walletd, Go or production serializers.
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


def build():
    manifests = json.loads((HERE / "vectors.json").read_text())["vectors"]
    proofs = {v["manifest"]: v for v in json.loads((HERE / "binding_proofs.json").read_text())["vectors"]}
    reference = policy.reference
    output = []
    with tempfile.TemporaryDirectory(prefix="walletd-public-policy-activation-") as tmp:
        key = Path(tmp) / "owner.der"
        key.write_bytes(bytes.fromhex("302e020100300506032b657004220420" + reference.KEYS[0]["seedHex"]))
        message = Path(tmp) / "hash.bin"
        for v in manifests:
            if v["name"] not in ("all-three-operations", "successor", "integer-boundaries"):
                continue
            i = v["input"]
            operation = "activate-" + v["name"]
            proof_bytes = b"" if v["name"] == "successor" else bytes.fromhex(proofs[v["name"]]["signedCborHex"])
            proof_hash = hashlib.sha256(b"agent-wallet/policy-agent-possession-proof/v1" + proof_bytes).digest() if proof_bytes else bytes(32)
            body = {1: 1, 2: i["environment"], 3: i["instance"], 4: i["wallet"], 5: i["keyRef"], 6: operation,
                    7: bytes.fromhex(v["hashHex"]), 8: proof_hash}
            encoded = reference.cbor.cbor(body)
            body_hash = hashlib.sha256(b"agent-wallet/policy-activation-body/v1" + encoded).digest()
            resolution = {1: 1, 2: i["environment"], 3: i["instance"], 4: i["wallet"], 5: i["keyRef"],
                          6: "resolve-" + v["name"], 7: operation, 8: body_hash}
            resolution_bytes = reference.cbor.cbor(resolution)
            resolution_hash = hashlib.sha256(b"agent-wallet/policy-activation-resolution/v1" + resolution_bytes).digest()
            owner = reference.cbor.owner("owner", "wallet", 2)
            owner["header"].update(environment=i["environment"], resource={"kind": "wallet", "instanceId": i["instance"], "walletId": i["wallet"]},
                                    keyIdHex=policy.key_id(reference.KEYS[0]["publicKeyHex"]).hex(), credentialVersion=i["ownerVersion"],
                                    bodyType="policy.write.v1", bodyHashHex=body_hash.hex())
            owner.update(messageId="owner-" + v["name"], request={"requestId": operation, "idempotencyKey": operation},
                         issuedAt=str(int(i["notBefore"]) + 1000), expiry=str(int(i["notBefore"]) + 61000))
            owner_wire = reference.cbor.message_map("owner", owner)
            owner_hash = hashlib.sha256(reference.cbor.DOMAINS["owner"].encode() + reference.cbor.cbor(owner_wire)).digest()
            message.write_bytes(owner_hash)
            signature = reference.run("pkeyutl", "-sign", "-rawin", "-inkey", key, "-keyform", "DER", "-in", message)
            signed = reference.cbor.cbor({1: owner_wire, 2: signature})
            proof = hashlib.sha256(b"agent-wallet/authenticated-proof/v1\x00" + reference.cbor.DOMAINS["owner"].encode() + b"\x00" + signed).digest()
            output.append({"manifest": v["name"], "operationID": operation, "possessionHashHex": proof_hash.hex(),
                           "bodyCborHex": encoded.hex(), "bodyHashHex": body_hash.hex(), "resolutionOperationID": "resolve-" + v["name"],
                           "resolutionCborHex": resolution_bytes.hex(), "resolutionHashHex": resolution_hash.hex(),
                           "ownerCborHex": signed.hex(), "ownerSigningHashHex": owner_hash.hex(), "ownerProofHashHex": proof.hex()})
    return {"schema": "agent-wallet/policy-activation-vectors/v1", "vectors": output}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    value = build()
    target = HERE / "activation_vectors.json"
    if args.write:
        target.write_text(json.dumps(value, indent=2) + "\n")
    else:
        assert json.loads(target.read_text()) == value, "Frozen activation answers differ; investigate, do not regenerate."
    print(f"{'Wrote' if args.write else 'Verified'} {len(value['vectors'])} independent policy activation/resolution vectors.")
