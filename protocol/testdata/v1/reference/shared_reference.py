"""Build/check supplemental PUBLIC vectors; never call Go or rewrite old answers.

--write updates only body_inputs_v1.json, rejection_vectors_v1.json and the suite
manifest. Historical six JSON files must keep their original SHA-256 fingerprints.
"""
import argparse
import copy
import hashlib
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
import messages_reference as ref

ROOT = Path(__file__).resolve().parent.parent
LEGACY = {
    "canonical_messages_v1.json": "58afaeabc4fd650e81b99c3135ec3871dca52c60a3570cef6220473a52af72f5",
    "instance_init_v1.json": "e3bf8efb9aba8636819eba68bdc1729be861108d96f45e906bdcdd1ed9875f7a",
    "credential_rotation_v1.json": "b0fa019950397e707f887642d59ca4abd09c719c058e3104dedbbcf1312b6067",
    "ed25519_v1.json": "0c720e436eb21a9ac793f2ce4ae1a6a281c8be1023c7eab4bc0e3f55383d1441",
    "authenticated_proofs_v1.json": "430e24c0b8efa37ae24b874f609458452fd6cbaca5a7ffecc261542cb742a4a4",
    "replay_bindings_v1.json": "079fe29995a1af32ba64ec30bce92c9610b093e281c954a43b0143de4fb2ca9a",
}


def body_inputs():
    keys = json.loads((ROOT / "ed25519_v1.json").read_text())["keys"]
    old, new = keys[0]["publicKeyHex"], keys[1]["publicKeyHex"]
    result = []
    for index, v in enumerate(json.loads((ROOT / "instance_init_v1.json").read_text())):
        data = {k: v[k] for k in ("instanceId", "operationId", "nodeRole", "environment")}
        data["ownerPublicKeyHex"] = v["ownerPublicKey"]
        result.append(dict(name="init-" + v["nodeRole"] + "-" + v["environment"], kind="init",
                           expectedFile="instance_init_v1.json", expectedIndex=str(index), input=data))
    common = dict(instanceId="instance-1", operationId="rotate-1",
                  expectedCredentialVersion="2", expectedRecordVersion="3")
    device = dict(common, deviceId="device-a")
    inputs = [
        ("owner", dict(common, publicKeyHex=new)),
        ("agent", dict(common, walletId="a", agentId="agent-a", expectedBindingVersion="5",
                       publicKeyHex=new, scopes=["transaction.prepare", "wallet.read"])),
        ("device", device),
        ("statement", dict(device, previousPublicKeyHex=old, publicKeyHex=new, ownerCommandHashHex="33" * 32)),
        ("resolution", dict(instanceId="instance-1", operationId="resolve-1", targetWalletId="a",
                            targetOperationId="rotate-1", principalKind="agent", bodyHashHex="44" * 32)),
    ]
    for index, (kind, value) in enumerate(inputs):
        result.append(dict(name="rotation-" + kind, kind=kind, expectedFile="credential_rotation_v1.json",
                           expectedIndex=str(index), input=value))
    return dict(formatVersion="1", vectors=result)


def rejections():
    source = json.loads((ROOT / "canonical_messages_v1.json").read_text())["vectors"]
    identity = json.loads((ROOT / "ed25519_v1.json").read_text())
    cases = []
    for kind in ("agent", "owner", "recovery", "peer"):
        v = next(v for v in source if v["kind"] == kind)
        message = ref.message_map(kind, v["input"])
        signature = bytes.fromhex(v["signatureHex"])
        envelope = {1: message, 2: signature}
        original = ref.cbor(envelope)

        def add(name, wire, canonical=True, stage="decode", public=None):
            value = dict(name=kind + "-" + name, kind=kind, stage=stage,
                         canonical=canonical, signedCborHex=wire.hex())
            if public is not None:
                value["publicKeyHex"] = public
            cases.append(value)

        add("unknown-envelope-field", ref.cbor(envelope | {3: 0}))
        add("missing-signature", ref.cbor({1: message}))
        add("short-signature", ref.cbor({1: message, 2: signature[:-1]}))
        add("zero-signature", ref.cbor({1: message, 2: bytes(64)}))
        add("null-signature", original.replace(ref.cbor(signature), b"\xf6", 1))
        changed = copy.deepcopy(message)
        changed[1][99] = 0
        add("unknown-header-field", ref.cbor({1: changed, 2: signature}))
        changed = copy.deepcopy(message)
        del changed[1][4][3]
        add("missing-explicit-wallet-id", ref.cbor({1: changed, 2: signature}))
        for label, value in (("zero-credential", 0), ("credential-overflow", 2**63), ("text-credential", "1")):
            changed = copy.deepcopy(message)
            changed[1][7] = value
            add(label, ref.cbor({1: changed, 2: signature}))
        changed = copy.deepcopy(message)
        changed[1][2] = ref.DOMAINS["owner" if kind != "owner" else "recovery"]
        add("wrong-domain", ref.cbor({1: changed, 2: signature}))
        changed = copy.deepcopy(message)
        changed[1][5] = "ecdsa"
        add("wrong-algorithm", ref.cbor({1: changed, 2: signature}))
        add("duplicate-envelope-key", b"\xa3\x01" + ref.cbor(message) + b"\x02" + ref.cbor(signature) + b"\x02" + ref.cbor(signature), False)
        add("unsorted-envelope", b"\xa2\x02" + ref.cbor(signature) + b"\x01" + ref.cbor(message), False)
        add("nonshort-key", b"\xa2\x18\x01" + original[2:], False)
        add("indefinite-envelope", b"\xbf" + original[1:] + b"\xff", False)
        add("tagged-envelope", b"\xd8\x18" + original, False)
        header = ref.cbor(message[1])
        assert header[:3] == b"\xa9\x01\x01"
        add("float-api-version", original.replace(header, b"\xa9\x01\xf9\x3c\x00" + header[3:], 1), False)
        env = ref.cbor(v["input"]["header"]["environment"])
        add("invalid-utf8", original.replace(env, b"\x61\xff", 1), False)
        add("trailing-item", original + b"\x00", False)
        add("truncated", original[:-1], False)

        signed = next(m for m in identity["messages"] if m["name"] == v["name"])
        key = identity["keys"][signed["keyIndex"]]
        public = key["publicKeyHex"]
        real_sig = bytes.fromhex(signed["signatureHex"])
        actual = copy.deepcopy(message)
        actual[1][6] = bytes.fromhex(key["keyIdHex"])
        assert ref.cbor({1: actual, 2: real_sig}).hex() == signed["signedCborHex"]
        add("tampered-signature", ref.cbor({1: actual, 2: real_sig[:-1] + bytes([real_sig[-1] ^ 1])}), stage="verify", public=public)
        changed = copy.deepcopy(actual)
        changed[1][9] = bytes([actual[1][9][0] ^ 1]) + actual[1][9][1:]
        add("tampered-body-hash", ref.cbor({1: changed, 2: real_sig}), stage="verify", public=public)
        add("noncanonical-s", ref.cbor({1: actual, 2: real_sig[:32] + b"\xff" * 32}), stage="verify", public=public)
        wrong = identity["keys"][(signed["keyIndex"] + 1) % 3]["publicKeyHex"]
        add("wrong-public-key", ref.cbor({1: actual, 2: real_sig}), stage="verify", public=wrong)

    for name, public in (("short-key", "00" * 31), ("zero-key", "00" * 32),
                         ("identity-point", "01" + "00" * 31), ("noncanonical-point", "ff" * 32)):
        cases.append(dict(name=name, kind="public-key", stage="key", publicKeyHex=public))
    return dict(formatVersion="1", vectors=cases)


def serialized(value):
    return (json.dumps(value, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def build():
    ref.self_check()
    for filename, fingerprint in LEGACY.items():
        assert hashlib.sha256((ROOT / filename).read_bytes()).hexdigest() == fingerprint, "historical answer changed: " + filename
    supplemental = {"body_inputs_v1.json": serialized(body_inputs()),
                    "rejection_vectors_v1.json": serialized(rejections())}
    files = []
    for filename in sorted(LEGACY.keys() | supplemental.keys()):
        raw = supplemental[filename] if filename in supplemental else (ROOT / filename).read_bytes()
        files.append(dict(file=filename, sha256Hex=hashlib.sha256(raw).hexdigest(), historical=filename in LEGACY))
    manifest = dict(suiteVersion="1", profile="RFC8949-length-first/no-float/no-tag/v1",
                    files=files, messageKinds=["agent", "owner", "recovery", "peer"],
                    signatureMode="pure Ed25519 over the 32 raw SigningHash bytes; not Ed25519ph/ctx",
                    signingHashRule="SHA-256(ASCII(domain) || canonicalMessageBytes)",
                    proofHashRule="SHA-256(ASCII(agent-wallet/authenticated-proof/v1) || NUL || ASCII(domain) || NUL || canonicalSignedEnvelopeBytes)",
                    keyIdRule="SHA-256(ASCII(agent-wallet/ed25519-key-id/v1) || NUL || publicKeyBytes)")
    supplemental["manifest_v1.json"] = serialized(manifest)
    return supplemental


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    for filename, raw in build().items():
        if args.write:
            (ROOT / filename).write_bytes(raw)
        else:
            assert (ROOT / filename).read_bytes() == raw, "shared fixture drift: " + filename
    print("verified six unchanged historical files, nine body inputs and 104 rejection cases")
