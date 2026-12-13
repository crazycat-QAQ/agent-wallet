"""Read-only independent public signature fixtures. Test math, never wallet code."""
import hashlib
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


UNSIGNED = load("signature_unsigned_reference", HERE.parent / "eip1559-unsigned-v1/reference_verify.py")
SECP = load("signature_secp_reference", UNSIGNED.INTERNAL / "adapters/localhd/testdata/secp256k1/reference_verify.py")


def expected(row, unsigned):
    # From is not in the EVM signing preimage. The Go test replaces it with this
    # known public fixture sender, then separately checks the full business hash.
    _, digest_hex = UNSIGNED.expected(unsigned)
    digest = bytes.fromhex(digest_hex)
    private = int(row["privateScalarHex"], 16)  # PUBLIC TEST KEY, no wallet secret.
    assert 0 < private < SECP.N
    point = SECP.mul(private)
    public = SECP.compressed(point)
    sender = "0x" + UNSIGNED.REFERENCE.keccak256(
        point[0].to_bytes(32, "big") + point[1].to_bytes(32, "big"))[-20:].hex()
    if "testNonceHex" in row:
        # Deliberately chosen PUBLIC TEST nonce for valid s=1 / s=floor(n/2).
        # This tests boundaries, not production nonce generation.
        nonce = int(row["testNonceHex"], 16)
        r_point = SECP.mul(nonce)
        assert r_point[0] < SECP.N
        r = r_point[0]
        s = (pow(nonce, -1, SECP.N) * (int.from_bytes(digest, "big") + r * private)) % SECP.N
        assert 0 < s <= SECP.N // 2
        signature = r.to_bytes(32, "big") + s.to_bytes(32, "big") + bytes([r_point[1] & 1])
    else:
        signature = SECP.sign(private, digest)
    SECP.verify_and_recover(digest, signature, public)
    return {"publicKeyHex": public.hex(), "signatureHex": signature.hex(),
            "sender": sender, "signingDigestHex": digest_hex,
            "rHex": signature[:32].hex(), "sHex": signature[32:64].hex(),
            "yParity": signature[64]}


def main():
    raw = (HERE / "vectors.json").read_bytes()
    manifest = json.loads((HERE / "manifest.json").read_text())
    assert hashlib.sha256(raw).hexdigest() == manifest["sha256"]
    doc = json.loads(raw)
    assert doc["schema"] == "walletd/eip1559-signature/v1" and len(doc["vectors"]) == 16
    source = json.loads((HERE.parent / "eip1559-unsigned-v1/vectors.json").read_text())
    by_name = {row["name"]: row for row in source["vectors"]}
    parity = set()
    for row in doc["vectors"]:
        result = expected(row, by_name[row["unsignedVector"]])
        assert all(row[key] == value for key, value in result.items()), row["name"]
        parity.add(row["yParity"])
    assert parity == {0, 1}
    boundaries = doc["vectors"][-2:]
    assert int(boundaries[0]["rHex"], 16) < 2**248 and int(boundaries[0]["sHex"], 16) == 1
    assert int(boundaries[1]["sHex"], 16) == SECP.N // 2
    print("Verified 16 independent EIP-1559 R/S/yParity/public-key/sender answers.")


if __name__ == "__main__":
    main()
