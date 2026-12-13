"""Read-only independent Type-2 RLP/Keccak reference. Test use only."""
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
INTERNAL = HERE.parents[4]
SPEC = importlib.util.spec_from_file_location(
    "unsigned_public_keccak_reference", HERE.parent / "public-key-address-v1/reference_verify.py")
REFERENCE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(REFERENCE)


def rlp(value):
    if isinstance(value, int):
        assert value >= 0
        value = value.to_bytes((value.bit_length() + 7) // 8, "big")
    if isinstance(value, list):
        body = b"".join(rlp(item) for item in value)
        base = 0xc0
    else:
        assert isinstance(value, bytes)
        if len(value) == 1 and value[0] < 0x80:
            return value
        body = value
        base = 0x80
    if len(body) <= 55:
        return bytes([base + len(body)]) + body
    size = len(body).to_bytes((len(body).bit_length() + 7) // 8, "big")
    return bytes([base + 55 + len(size)]) + size + body


def source_input(vector):
    if "planVector" in vector:
        corpus = json.loads((INTERNAL / "adapters/canonicalcbor/testdata/evm-plan-v1/vectors.json").read_text())
        return next(item["input"] for item in corpus["vectors"] if item["name"] == vector["planVector"])
    return vector["input"]


def expected(vector):
    value = source_input(vector)
    if "dataRepeatHex" in value:
        data = bytes.fromhex(value["dataRepeatHex"]) * value["dataRepeatCount"]
    else:
        data = bytes.fromhex(value["data"][2:])
    to = bytes.fromhex(value["to"][2:])
    assert len(to) == 20 and len(data) <= 65536
    assert 0 < int(value["chainID"]) < 2**256 and 0 <= int(value["nonce"]) < 2**64 - 1
    payload = [int(value["chainID"]), int(value["nonce"]), int(value["tip"]),
               int(value["fee"]), int(value["gasLimit"]), to,
               int(value["nativeValue"]), data, []]
    preimage = b"\x02" + rlp(payload)
    unsigned = b"\x02" + rlp(payload + [0, 0, 0])
    digest = REFERENCE.keccak256(preimage)
    assert digest != REFERENCE.keccak256(unsigned)
    assert digest != REFERENCE.keccak256(rlp(payload))
    return unsigned.hex(), digest.hex()


if __name__ == "__main__":
    assert REFERENCE.keccak256(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    doc = json.loads((HERE / "vectors.json").read_text())
    assert doc["schema"] == "walletd/eip1559-unsigned/v1" and len(doc["vectors"]) == 14
    for vector in doc["vectors"]:
        unsigned, digest = expected(vector)
        assert unsigned == vector["unsignedHex"], vector["name"]
        assert digest == vector["signingDigestHex"], vector["name"]
    print("Verified 14 independent EIP-1559 unsigned RLP/signing-digest vectors.")
