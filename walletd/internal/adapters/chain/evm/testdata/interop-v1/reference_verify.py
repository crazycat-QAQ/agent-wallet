"""Read-only second reference: stdlib HD/ECDSA/RLP/Keccak checks of ethers output."""
import hashlib
import importlib.util
import json
import unicodedata
from pathlib import Path

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("interop_signature_reference", HERE.parent / "eip1559-signature-v1/reference_verify.py")
REFERENCE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(REFERENCE)
SECP = REFERENCE.SECP
KECCAK = REFERENCE.UNSIGNED.REFERENCE.keccak256
RLP = REFERENCE.UNSIGNED.rlp


def verify(row):
    i, e = row["input"], row["expected"]
    seed = hashlib.pbkdf2_hmac("sha512", unicodedata.normalize("NFKD", i["mnemonic"]).encode(),
                             ("mnemonic" + unicodedata.normalize("NFKD", i["passphrase"])).encode(), 2048)
    private = SECP.child_private(seed, i["path"])
    point = SECP.mul(private)
    public = SECP.compressed(point)
    sender = "0x" + KECCAK(point[0].to_bytes(32, "big") + point[1].to_bytes(32, "big"))[-20:].hex()
    assert e["privateKey"] == "0x" + private.to_bytes(32, "big").hex()
    assert e["publicKey"] == "0x" + public.hex() and e["from"] == sender
    kind = i["operation"]
    if kind == "EVM_NATIVE_TRANSFER":
        to, value, data = i["to"], int(i["amount"]), b""
    elif kind == "EVM_ERC20_TRANSFER":
        to, value = i["tokenContract"], 0
        data = KECCAK(b"transfer(address,uint256)")[:4] + bytes(12) + bytes.fromhex(i["to"][2:]) + int(i["amount"]).to_bytes(32, "big")
    else:
        assert kind == "EVM_TRUSTED_CONTRACT_CALL"
        to, value = i["contractAddress"], int(i["nativeValue"])
        data = bytes.fromhex(i["dataRepeatHex"]) * i["dataRepeatCount"] if "dataRepeatHex" in i else bytes.fromhex(i["data"][2:])
    assert len(data) <= 65536
    assert e["to"] == to and e["value"] == str(value) and e["data"] == "0x" + data.hex()
    payload = [int(i["chainID"]), int(i["nonce"]), int(i["maxPriorityFeePerGas"]), int(i["maxFeePerGas"]),
               int(i["gasLimit"]), bytes.fromhex(to[2:]), value, data, []]
    unsigned = b"\x02" + RLP(payload)
    digest = KECCAK(unsigned)
    signature = SECP.sign(private, digest)
    SECP.verify_and_recover(digest, signature, public)
    signed = b"\x02" + RLP(payload + [signature[64], int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:64], "big")])
    assert e["unsignedSerialized"] == "0x" + unsigned.hex()
    assert e["signingDigest"] == "0x" + digest.hex() and e["signature"] == "0x" + signature.hex()
    assert e["rawSignedTransaction"] == "0x" + signed.hex() and e["txHash"] == "0x" + KECCAK(signed).hex()


def main():
    manifest = json.loads((HERE / "manifest.json").read_text())
    assert manifest["schema"] == "walletd/evm-interop-manifest/v1"
    for name in ("vectors.json", "reference/package.json", "reference/package-lock.json", "reference_verify.mjs", "reference_verify.py"):
        assert hashlib.sha256((HERE / name).read_bytes()).hexdigest() == manifest["files"][name], name
    lock = json.loads((HERE / "reference/package-lock.json").read_text())
    ethers = lock["packages"]["node_modules/ethers"]
    assert ethers["version"] == "6.17.0"
    assert ethers["integrity"] == "sha512-BpyrpIPJ3ydEVow8zGaz1DuPS7YU8DcWxuBnY9a0UA/lvAPwrMr+EPXsfrul628SRaekPNeIM4UFh/91GWZang=="
    doc = json.loads((HERE / "vectors.json").read_text())
    assert doc["schema"] == "walletd/evm-interop/v1" and doc["reference"] == {"tool": "ethers", "version": "6.17.0", "provider": None}
    assert len(doc["vectors"]) == 12 and len({r["name"] for r in doc["vectors"]}) == 12
    for row in doc["vectors"]:
        verify(row)
    print("Verified 12 ethers interop vectors independently with Python HD/ECDSA/RLP/Keccak.")


if __name__ == "__main__":
    main()
