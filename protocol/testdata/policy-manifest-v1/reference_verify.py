"""Independent policy v1 vectors: Python CBOR/SHA256 and OpenSSL Ed25519.

Only published RFC 8032 test keys. Default is read-only; --write is initial
fixture creation, never a way to repair a changed implementation's tests.
"""
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("identity_reference", HERE.parent / "v1/reference/ed25519_reference.py")
reference = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reference)
DOMAIN = b"agent-wallet/policy-manifest/v1"
RULES_DOMAIN = b"agent-wallet/policy-rules/v1"


def encode(value):
    if type(value) is bool:
        return b"\xf5" if value else b"\xf4"
    if type(value) is list:
        return reference.cbor.head(4, len(value)) + b"".join(encode(v) for v in value)
    if type(value) is dict:
        entries = sorted(((encode(k), encode(v)) for k, v in value.items()), key=lambda p: (len(p[0]), p[0]))
        return reference.cbor.head(5, len(entries)) + b"".join(k + v for k, v in entries)
    return reference.cbor.cbor(value)


def amount(value):
    return {1: int(value[0]).to_bytes(32, "big"), 2: int(value[1]).to_bytes(32, "big")}


def metadata(value):
    return {1: int(value[0]), 2: int(value[1])}


def chain_wire(v):
    return {1: "eip155", 2: v["chainID"], 3: "evm/eip1559/v1", 4: 1,
            5: v["allowNative"], 6: [bytes.fromhex(a) for a in v["recipients"]],
            7: [bytes.fromhex(a) for a in v["denied"]],
            8: [{1: bytes.fromhex(t["contract"]), 2: metadata(t["metadata"]), 3: amount(t["amount"])} for t in v["tokens"]],
            9: [{1: bytes.fromhex(a), 2: "all_methods", 3: "outer_transaction_only"} for a in v["trusted"]],
            10: metadata(v["nativeMetadata"]), 11: amount(v["nativeValue"]),
            12: {1: int(v["fees"][0]), 2: int(v["fees"][1]).to_bytes(32, "big"), 3: int(v["fees"][2]).to_bytes(32, "big")},
            13: amount(v["gasBudget"]), 14: int(v["outstanding"]), 15: int(v["variants"])}


def key_id(public):
    return hashlib.sha256(reference.PREFIX + bytes.fromhex(public)).digest()


def wire(i):
    r = i["rules"]
    rules = {1: 1, 2: r["window"], 3: int(r["count"]), 4: r["countReverted"],
             5: {1: int(r["rate"][0]), 2: int(r["rate"][1])}, 6: [chain_wire(v) for v in r["chains"]]}
    rules_hash = hashlib.sha256(RULES_DOMAIN + encode(rules)).digest()
    owner, agent = reference.KEYS[0], reference.KEYS[1]
    fields = {1: DOMAIN.decode(), 2: 1, 3: i["environment"], 4: i["instance"], 5: i["wallet"], 6: i["keyRef"],
              7: int(i["policyVersion"]), 8: bytes.fromhex(i["previousHash"]), 9: "ed25519", 10: int(i["ownerVersion"]),
              11: key_id(owner["publicKeyHex"]),
              12: {1: i["agentID"], 2: bytes.fromhex(agent["publicKeyHex"]), 3: key_id(agent["publicKeyHex"]),
                   4: int(i["agentVersion"]), 5: int(i["bindingVersion"]), 6: i["agentStatus"], 7: i["scopes"]},
              13: int(i["notBefore"]), 14: int(i["expiresAt"]), 15: rules_hash, 16: rules}
    return fields, rules_hash


def inputs():
    chain = {"chainID": "1", "allowNative": True, "recipients": ["11" * 20, "22" * 20], "denied": ["33" * 20],
             "tokens": [{"contract": "44" * 20, "metadata": ["6", "1"], "amount": ["1000000", "5000000"]}],
             "trusted": ["55" * 20], "nativeMetadata": ["18", "1"], "nativeValue": ["1000000000000000000", "5000000000000000000"],
             "fees": ["100000", "2000000000", "1000000000"], "gasBudget": ["200000000000000", "1000000000000000"], "outstanding": "4", "variants": "3"}
    base = {"environment": "test", "instance": "instance-1", "wallet": "wallet-1", "keyRef": "key-1", "policyVersion": "1",
            "previousHash": "00" * 32, "ownerVersion": "1", "agentID": "agent-1", "agentVersion": "1", "bindingVersion": "1",
            "agentStatus": "ACTIVE", "scopes": ["transaction.confirm", "transaction.prepare", "wallet.read"],
            "notBefore": "1800000000000", "expiresAt": "1800086400000",
            "rules": {"window": "rolling_24h", "count": "100", "countReverted": True, "rate": ["60", "10"], "chains": [chain]}}
    result = [("all-three-operations", copy.deepcopy(base))]
    transfer = copy.deepcopy(base); transfer["rules"]["chains"][0]["trusted"] = []
    result.append(("transfer-without-trusted-grant", transfer))
    denied = copy.deepcopy(base); denied["agentStatus"] = "REVOKED"; denied["rules"].update(chains=[], count="0", rate=["60", "0"], countReverted=False)
    result.append(("revoked-deny-all", denied))
    next_policy = copy.deepcopy(base); next_policy["policyVersion"] = "2"
    next_policy["previousHash"] = hashlib.sha256(DOMAIN + encode(wire(base)[0])).hexdigest()
    next_policy["rules"].update(window="utc_day", count="10")
    result.append(("successor", next_policy))
    multi = copy.deepcopy(base); second = copy.deepcopy(chain); second["chainID"] = "137"; multi["rules"]["chains"].append(second)
    result.append(("same-address-two-chains", multi))
    boundary = copy.deepcopy(base)
    boundary.update(policyVersion=str(2**63-1), previousHash="ab" * 32, ownerVersion=str(2**53+1), agentVersion=str(2**63-1), bindingVersion=str(2**63-1))
    c = boundary["rules"]["chains"][0]; c.update(chainID=str(2**256-1), fees=[str(2**64-1), "0", "0"], nativeValue=[str(2**256-1)] * 2, gasBudget=["0", "0"], outstanding=str(2**63-1))
    c["tokens"][0].update(metadata=["255", str(2**63-1)], amount=[str(2**256-1)] * 2)
    result.append(("integer-boundaries", boundary))
    return result


def build():
    reference.cbor.self_check()
    vectors = []
    with tempfile.TemporaryDirectory(prefix="walletd-public-policy-") as tmp:
        key = Path(tmp) / "rfc8032-owner.der"
        key.write_bytes(bytes.fromhex("302e020100300506032b657004220420" + reference.KEYS[0]["seedHex"]))
        assert reference.run("pkey", "-inform", "DER", "-in", key, "-pubout", "-outform", "DER").hex() == "302a300506032b6570032100" + reference.KEYS[0]["publicKeyHex"]
        message = Path(tmp) / "digest.bin"
        for name, value in inputs():
            fields, rules_hash = wire(value)
            encoded = encode(fields); digest = hashlib.sha256(DOMAIN + encoded).digest(); message.write_bytes(digest)
            signature = reference.run("pkeyutl", "-sign", "-rawin", "-inkey", key, "-keyform", "DER", "-in", message)
            vectors.append({"name": name, "input": value, "cborHex": encoded.hex(), "hashHex": digest.hex(), "rulesHashHex": rules_hash.hex(),
                            "signatureHex": signature.hex(), "signedCborHex": encode({1: fields, 2: digest, 3: signature}).hex()})
    return {"schema": "agent-wallet/policy-manifest-vectors/v1", "source": "Python reference CBOR/hashlib + OpenSSL pure Ed25519; RFC 8032 public fixtures", "vectors": vectors}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__); parser.add_argument("--write", action="store_true"); args = parser.parse_args()
    expected = build(); target = HERE / "vectors.json"
    if args.write:
        target.write_text(json.dumps(expected, indent=2) + "\n")
    else:
        assert json.loads(target.read_text()) == expected, "Frozen policy v1 vectors differ; investigate, do not regenerate."
    print(f"{'Wrote' if args.write else 'Verified'} {len(expected['vectors'])} independent policy manifest/signature vectors.")
