"""Read-only independent Type-2 signed encoding. Public test keys only."""
import hashlib
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location(
    "assembly_signature_reference", HERE.parent / "eip1559-signature-v1/reference_verify.py")
SIGNATURE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SIGNATURE)


def sources():
    signatures = json.loads((HERE.parent / "eip1559-signature-v1/vectors.json").read_text())
    unsigned = json.loads((HERE.parent / "eip1559-unsigned-v1/vectors.json").read_text())
    assert signatures["schema"] == "walletd/eip1559-signature/v1"
    assert unsigned["schema"] == "walletd/eip1559-unsigned/v1"
    return signatures["vectors"], {row["name"]: row for row in unsigned["vectors"]}


def expected(signature, unsigned):
    values = SIGNATURE.expected(signature, unsigned)
    assert all(signature[key] == value for key, value in values.items())
    return encode(values, unsigned)


def encode(values, unsigned):
    inputs = SIGNATURE.UNSIGNED.source_input(unsigned)
    data = (bytes.fromhex(inputs["dataRepeatHex"]) * inputs["dataRepeatCount"]
            if "dataRepeatHex" in inputs else bytes.fromhex(inputs["data"][2:]))
    payload = [int(inputs["chainID"]), int(inputs["nonce"]), int(inputs["tip"]),
               int(inputs["fee"]), int(inputs["gasLimit"]), bytes.fromhex(inputs["to"][2:]),
               int(inputs["nativeValue"]), data, [], values["yParity"],
               int(values["rHex"], 16), int(values["sHex"], 16)]
    encoded = b"\x02" + SIGNATURE.UNSIGNED.rlp(payload)
    assert len(encoded) <= 65536 + 512
    return encoded.hex()


def alternate(signature, unsigned):
    # Another valid low-S signature from the SAME public test key and digest.
    # A different public nonce is intentional test data, never wallet code.
    secp = SIGNATURE.SECP
    digest = bytes.fromhex(signature["signingDigestHex"])
    nonce = 2
    point = secp.mul(nonce)
    assert point[0] < secp.N
    r = point[0]
    s = (pow(nonce, -1, secp.N) * (int.from_bytes(digest, "big") + r * int(signature["privateScalarHex"], 16))) % secp.N
    parity = point[1] & 1
    if s > secp.N // 2:
        s, parity = secp.N - s, parity ^ 1
    compact = r.to_bytes(32, "big") + s.to_bytes(32, "big") + bytes([parity])
    secp.verify_and_recover(digest, compact, bytes.fromhex(signature["publicKeyHex"]))
    assert compact.hex() != signature["signatureHex"]
    values = {"rHex": compact[:32].hex(), "sHex": compact[32:64].hex(), "yParity": parity}
    return compact.hex(), encode(values, unsigned)


def main():
    raw = (HERE / "vectors.json").read_bytes()
    assert hashlib.sha256(raw).hexdigest() == json.loads((HERE / "manifest.json").read_text())["sha256"]
    doc = json.loads(raw)
    assert doc["schema"] == "walletd/eip1559-assembly/v1" and len(doc["vectors"]) == 16
    signatures, unsigned = sources()
    signatures = {row["name"]: row for row in signatures}
    assert len({row["signatureVector"] for row in doc["vectors"]}) == 16
    for row in doc["vectors"]:
        signature = signatures[row["signatureVector"]]
        assert row["signedHex"] == expected(signature, unsigned[signature["unsignedVector"]]), row["name"]
    first = doc["vectors"][0]
    signature = signatures[first["signatureVector"]]
    alternative, encoded = alternate(signature, unsigned[signature["unsignedVector"]])
    assert first["alternateSignatureHex"] == alternative and first["alternateSignedHex"] == encoded
    print("Verified 16 independent EIP-1559 assembled transaction byte vectors.")


if __name__ == "__main__":
    main()
