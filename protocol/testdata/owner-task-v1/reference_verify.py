#!/usr/bin/env python3
"""Verify the Task v1 Grant body using the independent pairing encodings."""
import hashlib
import hmac
import json
import pathlib
import runpy

ROOT = pathlib.Path(__file__).resolve().parent
pair_ref = runpy.run_path(str(ROOT.parent / "pairing-v1" / "reference_verify.py"))
cbor = pair_ref["cbor"]
public = pair_ref["public"]


def task_vectors(protected=False, sealed=False):
    pairs = json.loads((ROOT.parent / "pairing-v1" / "vectors.json").read_text())["vectors"]
    by_name = {v["name"]: public(v["input"]) for v in pairs}
    pair = by_name["authorization"]
    examples = [
        ("CREATE1", "WALLET_CREATE", True, True, "W1", "K1"),
        ("CREATE2", "WALLET_CREATE", False, True, "W2", "K2"),
        ("BIND3", "WALLET_BIND", False, False, "W3", "K3"),
        ("GENERATE3", "KEYGEN", False, True, "W3", "K3"),
    ]
    for task_id, kind, establish, retry, wallet_id, key_ref in examples:
        wallet = dict(by_name["wallet-binding"])
        wallet[4], wallet[5] = wallet_id, key_ref
        fields = {
            1: "agent-wallet/owner-wallet-task/v1", 2: task_id, 3: kind,
            4: establish, 5: retry, 6: cbor(pair), 7: cbor(wallet), 8: pair[7], 9: pair[8],
        }
        if protected:
            if kind == "WALLET_BIND":
                continue
            fields[1] = "agent-wallet/owner-wallet-task/protected/v1"
            parts = []
            for password, key in [(b"test wallet A", bytes([18]) * 32), (b"test wallet B", bytes([87]) * 32)]:
                parts.append(hashlib.sha256(b"agent-wallet/mpc-recovery-id/v1\x00" + key).digest())
                parts.append(hmac.digest(key, b"agent-wallet/mpc-wallet-password/v1\x00" + password, "sha256"))
            fields[10] = b"".join(parts)

        if sealed:
            if kind == "WALLET_BIND":
                continue
            fields[1] = "agent-wallet/owner-wallet-task/sealed/v1"
            recipients = []
            for number in (18, 87):
                # Public encoding fixture. HPKE ciphertext is exercised separately.
                pin = hashlib.sha256(bytes([number]) * 32).digest()
                ref = hashlib.sha256(b"agent-wallet/mpc-recovery-id/v1\x00" + bytes([number]) * 32).hexdigest()
                digest = hashlib.sha256(task_id.encode() + pin).digest()
                recipients.append([1, pin, "raw32", ref, digest])
            fields[11] = recipients
        def encode_value(value):
            if isinstance(value, bool):
                return bytes([0xf5 if value else 0xf4])
            return cbor(value)
        body = bytes([0xa0 + len(fields)]) + b"".join(cbor(k) + encode_value(v) for k, v in fields.items())
        digest = hashlib.sha256(fields[1].encode() + b"\x00" + body).hexdigest()
        yield {"id": task_id, "kind": kind, "body_hex": body.hex(), "hash_hex": digest}


if __name__ == "__main__":
    expected = json.loads((ROOT / "vectors.json").read_text())
    assert list(task_vectors()) == expected
    assert list(task_vectors(True)) == json.loads((ROOT / "protected-v1.json").read_text())
    assert list(task_vectors(sealed=True)) == json.loads((ROOT / "sealed-v1.json").read_text())
    print("Verified legacy, raw32 and signed sealed Owner task bodies and hashes")
