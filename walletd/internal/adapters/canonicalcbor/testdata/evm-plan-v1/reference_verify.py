"""Independent, offline, test-only EVM Plan CBOR/SHA-256 answers.

Default is read-only. --write is for initial fixture creation, never automatic
repair. Reuses the existing shared reference's primitive CBOR encoder, with
explicit null/array/map recursion for this closed schema. No walletd/Go code.
"""
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = Path(__file__).resolve().parents[6]
SPEC = importlib.util.spec_from_file_location(
    "shared_reference", ROOT / "protocol/testdata/v1/reference/messages_reference.py")
REFERENCE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(REFERENCE)
DOMAIN = "walletd/evm-transaction-plan/v1"


def encode(value):
    if value is None:
        return b"\xf6"
    if type(value) is list:
        return REFERENCE.head(4, len(value)) + b"".join(encode(v) for v in value)
    if type(value) is dict:
        entries = [(encode(k), encode(v)) for k, v in value.items()]
        entries.sort(key=lambda kv: (len(kv[0]), kv[0]))
        return REFERENCE.head(5, len(entries)) + b"".join(k + v for k, v in entries)
    return REFERENCE.cbor(value)


def uint256(text):
    n = int(text)
    assert str(n) == text and 0 <= n < 2**256
    return n.to_bytes(32, "big")


def wire(i):
    kind = i["operation"]
    to = bytes.fromhex(i["to"][2:])
    details = {1: "not_applicable", 2: None, 3: None, 4: None}
    accounting = "outer_transaction_only"
    if kind == "EVM_NATIVE_TRANSFER":
        details = {1: "native", 2: None, 3: to, 4: uint256(i["amount"])}
        accounting = "transfer"
    elif kind == "EVM_ERC20_TRANSFER":
        details = {1: "erc20", 2: to, 3: bytes.fromhex("33" * 20), 4: uint256(i["amount"])}
        accounting = "transfer"
    else:
        assert kind == "EVM_TRUSTED_CONTRACT_CALL"
    return {
        1: DOMAIN, 2: 1, 3: 1,
        4: {1: "eip155", 2: i["chainID"], 3: "evm/eip1559/v1", 4: 1,
            5: "instance-1", 6: "wallet-A", 7: "address-1", 8: "root-key-A",
            9: "local-hd/secp256k1/v1", 10: "bip32/secp256k1/v1",
            11: "m/44'/60'/0'/0/0", 12: b"\x01" + b"\x00" * 31},
        5: kind, 6: accounting,
        7: {1: 2, 2: bytes.fromhex(i["from"][2:]), 3: to, 4: int(i["nonce"]),
            5: uint256(i["nativeValue"]), 6: bytes.fromhex(i["data"][2:]),
            7: int(i["gasLimit"]), 8: uint256(i["fee"]), 9: uint256(i["tip"]), 10: []},
        8: details,
    }


def vectors():
    base = {"operation": "EVM_NATIVE_TRANSFER", "chainID": "1", "nonce": "0",
            "from": "0x" + "11" * 20, "to": "0x" + "22" * 20,
            "amount": "42", "nativeValue": "42", "data": "0x", "gasLimit": "21000",
            "fee": "2000000000", "tip": "1000000000"}
    inputs = [("native", base)]
    token = copy.deepcopy(base)
    token.update(operation="EVM_ERC20_TRANSFER", nonce="9", amount="1000000", nativeValue="0", gasLimit="100000",
                 data="0xa9059cbb" + "00" * 12 + "33" * 20 + int(1000000).to_bytes(32, "big").hex())
    inputs.append(("erc20", token))
    call = copy.deepcopy(base)
    call.update(operation="EVM_TRUSTED_CONTRACT_CALL", nonce="12", amount="", nativeValue="0", data="0xdeadbeef", gasLimit="100000")
    inputs.append(("trusted", call))
    for name, data in (("trusted-empty", "0x"), ("trusted-short", "0x010203")):
        v = copy.deepcopy(call)
        v["data"] = data
        inputs.append((name, v))
    maximum = copy.deepcopy(base)
    maximum.update(chainID=str(2**256-1), nonce=str(2**64-2), amount=str(2**256-1), nativeValue=str(2**256-1), gasLimit=str(2**64-1), fee="0", tip="0")
    inputs.append(("uint256-and-nonce-boundaries", maximum))
    results = []
    for name, i in inputs:
        encoded = encode(wire(i))
        results.append({"name": name, "input": i, "cborHex": encoded.hex(),
                        "hashHex": hashlib.sha256(DOMAIN.encode("ascii") + b"\x00" + encoded).hexdigest()})
    return {"schema": "walletd.evm-plan-vectors/v1", "domain": DOMAIN, "vectors": results}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    REFERENCE.self_check()
    assert encode({1: None, 2: []}).hex() == "a201f60280"
    result = vectors()
    destination = HERE / "vectors.json"
    if args.write:
        destination.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    else:
        assert json.loads(destination.read_text(encoding="utf-8")) == result, "EVM Plan vectors changed; investigate before updating"
    print("Verified 6 independent EVM Plan CBOR/SHA-256 vectors")
