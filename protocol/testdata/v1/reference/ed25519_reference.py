"""Independent public-fixture builder: reference CBOR + hashlib + OpenSSL.
Only RFC 8032 PUBLIC TEST SEEDS are used. Never supply real credentials.
Default checks existing vectors; --write explicitly replaces reviewed fixtures.
"""
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("reference_cbor", Path(__file__).with_name("messages_reference.py"))
cbor = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cbor)
PREFIX = b"agent-wallet/ed25519-key-id/v1\x00"
KEYS = [
    {"name": "rfc8032-test-1", "seedHex": "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
     "publicKeyHex": "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "messageHex": "",
     "signatureHex": "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"},
    {"name": "rfc8032-test-2", "seedHex": "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
     "publicKeyHex": "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "messageHex": "72",
     "signatureHex": "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"},
    {"name": "rfc8032-test-3", "seedHex": "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
     "publicKeyHex": "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "messageHex": "af82",
     "signatureHex": "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"},
]

def run(*args):
    result = subprocess.run(["openssl", *map(str, args)], capture_output=True)
    if result.returncode:
        raise RuntimeError("OpenSSL public fixture operation failed: " + result.stderr.decode())
    return result.stdout

def build():
    cbor.self_check()
    keys = copy.deepcopy(KEYS)
    messages = []
    with tempfile.TemporaryDirectory(prefix="walletd-public-identity-vectors-") as tmp:
        directory = Path(tmp)
        for index, key in enumerate(keys):
            key["keyIdHex"] = hashlib.sha256(PREFIX + bytes.fromhex(key["publicKeyHex"])).hexdigest()
            file = directory / f"public-fixture-{index}.der"
            file.write_bytes(bytes.fromhex("302e020100300506032b657004220420" + key["seedHex"]))
            public = run("pkey", "-inform", "DER", "-in", file, "-pubout", "-outform", "DER")
            assert public == bytes.fromhex("302a300506032b6570032100" + key["publicKeyHex"])
            data = directory / "message.bin"
            data.write_bytes(bytes.fromhex(key["messageHex"]))
            # OpenSSL pkeyutl cannot allocate its one-shot buffer for an empty
            # file. Go still checks RFC test 1's empty-message known answer;
            # every protocol signature below has a nonempty 32-byte message.
            if key["messageHex"]:
                assert run("pkeyutl", "-sign", "-rawin", "-inkey", file, "-keyform", "DER", "-in", data).hex() == key["signatureHex"]
        for fixture in cbor.build_vectors()["vectors"]:
            kind = fixture["kind"]
            index = {"agent": 0, "owner": 1, "recovery": 1, "peer": 2}[kind]
            key = keys[index]
            value = fixture["input"]
            value["header"]["keyIdHex"] = key["keyIdHex"]
            fields = cbor.message_map(kind, value)
            encoded = cbor.cbor(fields)
            digest = hashlib.sha256(cbor.DOMAINS[kind].encode("ascii") + encoded).digest()
            data = directory / "message.bin"
            data.write_bytes(digest)
            signature = run("pkeyutl", "-sign", "-rawin", "-inkey", directory / f"public-fixture-{index}.der", "-keyform", "DER", "-in", data)
            messages.append({"name": fixture["name"], "kind": kind, "keyIndex": index,
                "messageHashHex": digest.hex(), "signatureHex": signature.hex(),
                "signedCborHex": cbor.cbor({1: fields, 2: signature}).hex()})
    return {"formatVersion": 1, "source": "RFC8032 section 7.1; independent Python CBOR/SHA-256 + OpenSSL pure Ed25519", "keys": keys, "messages": messages}

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    expected = build()
    target = ROOT / "ed25519_v1.json"
    if args.write:
        target.write_text(json.dumps(expected, indent=2) + "\n")
        print("Wrote 3 RFC keys and 14 independent identity signature vectors.")
    else:
        assert json.loads(target.read_text()) == expected, "Vector mismatch; investigate instead of regenerating v1."
        print("Verified 3 RFC keys and 14 independent identity signature vectors.")
