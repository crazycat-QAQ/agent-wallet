"""Read-only independent signed transaction hashes. No Go/Geth/network."""
import hashlib
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("payload_assembly_reference", HERE.parent / "eip1559-assembly-v1/reference_verify.py")
ASSEMBLY = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ASSEMBLY)


def expected(raw_hex):
    raw = bytes.fromhex(raw_hex)
    assert 2 <= len(raw) <= 65536 + 512 and raw[0] == 2
    keccak = ASSEMBLY.SIGNATURE.UNSIGNED.REFERENCE.keccak256
    digest = keccak(raw)
    assert digest != hashlib.sha256(raw).digest()
    assert digest != hashlib.sha3_256(raw).digest()
    assert digest != keccak(raw[1:])
    return "0x" + digest.hex()


def main():
    ASSEMBLY.main()  # Independently check original signatures and signed encoding first.
    raw = (HERE / "vectors.json").read_bytes()
    assert hashlib.sha256(raw).hexdigest() == json.loads((HERE / "manifest.json").read_text())["sha256"]
    doc = json.loads(raw)
    assert doc["schema"] == "walletd/eip1559-payload/v1" and len(doc["vectors"]) == 16
    source = json.loads((HERE.parent / "eip1559-assembly-v1/vectors.json").read_text())
    by_name = {row["name"]: row for row in source["vectors"]}
    assert len({row["assemblyVector"] for row in doc["vectors"]}) == 16
    for row in doc["vectors"]:
        assembly = by_name[row["assemblyVector"]]
        assert row["expectedTxHash"] == expected(assembly["signedHex"]), row["name"]
        if "alternateSignedHex" in assembly:
            assert row["alternateTxHash"] == expected(assembly["alternateSignedHex"])
            assert row["expectedTxHash"] != row["alternateTxHash"]
    print("Verified 16 independent Expected TxHash vectors and one alternative-signature hash.")


if __name__ == "__main__":
    main()
