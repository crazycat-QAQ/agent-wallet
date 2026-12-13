"""Independent, test-only CBOR/SHA-256 vector builder (Python stdlib only).

Implements only the integer/text/bytes/map subset needed by these public fixtures,
following RFC 8949 section 4.2.3. Never imported or executed by walletd production.
Default action checks the checked-in file; --write explicitly replaces it.
Do not regenerate expected values simply to make an incompatible change pass.
"""

import argparse
import copy
import hashlib
import json
from pathlib import Path


DOMAINS = {
    "agent": "agent-wallet/agent-request/v1",
    "owner": "agent-wallet/owner-command/v1",
    "recovery": "agent-wallet/recovery-command/v1",
    "peer": "agent-wallet/device-envelope/v1",
    "audit-reserved": "agent-wallet/audit-event/v1",
    "policy-reserved": "agent-wallet/policy-manifest/v1",
}
DESTINATION = Path(__file__).resolve().parent.parent / "canonical_messages_v1.json"


def head(major, number):
    if not 0 <= number < 2**64:
        raise ValueError("fixture integer out of range")
    if number < 24:
        return bytes([(major << 5) | number])
    for width, additional in ((1, 24), (2, 25), (4, 26), (8, 27)):
        if number < 1 << (8 * width):
            return bytes([(major << 5) | additional]) + number.to_bytes(width, "big")
    raise AssertionError("unreachable")


def cbor(value):
    if type(value) is int:
        return head(0, value) if value >= 0 else head(1, -1 - value)
    if type(value) is bytes:
        return head(2, len(value)) + value
    if type(value) is str:
        encoded = value.encode("utf-8")
        return head(3, len(encoded)) + encoded
    if type(value) is dict:
        items = [(cbor(key), cbor(item)) for key, item in value.items()]
        items.sort(key=lambda pair: (len(pair[0]), pair[0]))
        return head(5, len(items)) + b"".join(key + item for key, item in items)
    raise TypeError("unsupported fixture type")


def self_check():
    for value, expected in (
        (0, "00"), (23, "17"), (24, "1818"), (100, "1864"),
        (2**64 - 1, "1bffffffffffffffff"), (-1, "20"),
        ("水", "63e6b0b4"), (b"\x00\xff", "4200ff"),
        ({24: "a", -1: "b"}, "a220616218186161"),
    ):
        assert cbor(value).hex() == expected
    assert hashlib.sha256(b"abc").hexdigest() == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


def header(kind, scope="wallet"):
    return {
        "apiVersion": "1", "domain": DOMAINS[kind], "environment": "test",
        "resource": {"kind": scope, "instanceId": "instance-a", "walletId": "wallet-a" if scope == "wallet" else ""},
        "algorithm": "ed25519", "keyIdHex": bytes(range(32)).hex(),
        "credentialVersion": "1", "bodyType": {
            "agent": "wallet.read.v1", "owner": "owner.rotate.v1",
            "recovery": "recovery.start.v1", "peer": "pairing.claim.v1",
        }[kind],
        "bodyHashHex": bytes(reversed(range(32))).hex(),
    }


def request():
    return {"requestId": "request-1", "idempotencyKey": "retry-1"}


def replay(sequence=1):
    return {"messageId": "message-1", "sessionId": "session-1", "sequence": str(sequence),
            "issuedAt": "1700000000000", "expiry": "1700000060000"}


def agent(sequence=1):
    return {"header": header("agent"), "agentId": "agent-a", "replay": replay(sequence), "request": request()}


def owner(kind="owner", scope="instance", sequence=1):
    return {"header": header(kind, scope), "messageId": "owner-message", "request": request(),
            "commandSequence": str(sequence), "previousCommandHashHex": "00" * 32 if sequence == 1 else bytes(range(32, 64)).hex(),
            "issuedAt": "1700000000000", "expiry": "1700000060000"}


def peer(scope="instance", role="policy"):
    return {"header": header("peer", scope), "senderInstanceId": "instance-b", "senderDeviceId": "device-b",
            "senderRole": role, "replay": replay(), "request": request()}


def header_map(h):
    r = h["resource"]
    return {1: int(h["apiVersion"]), 2: h["domain"], 3: h["environment"],
            4: {1: r["kind"], 2: r["instanceId"], 3: r["walletId"]}, 5: h["algorithm"],
            6: bytes.fromhex(h["keyIdHex"]), 7: int(h["credentialVersion"]),
            8: h["bodyType"], 9: bytes.fromhex(h["bodyHashHex"])}


def request_map(r):
    return {1: r["requestId"], 2: r["idempotencyKey"]}


def replay_map(r):
    return {1: r["messageId"], 2: r["sessionId"], 3: int(r["sequence"]), 4: int(r["issuedAt"]), 5: int(r["expiry"])}


def message_map(kind, m):
    if kind == "agent":
        return {1: header_map(m["header"]), 2: m["agentId"], 3: replay_map(m["replay"]), 4: request_map(m["request"])}
    if kind in ("owner", "recovery"):
        return {1: header_map(m["header"]), 2: m["messageId"], 3: request_map(m["request"]),
                4: int(m["commandSequence"]), 5: bytes.fromhex(m["previousCommandHashHex"]),
                6: int(m["issuedAt"]), 7: int(m["expiry"])}
    if kind == "peer":
        return {1: header_map(m["header"]), 2: m["senderInstanceId"], 3: m["senderDeviceId"],
                4: m["senderRole"], 5: replay_map(m["replay"]), 6: request_map(m["request"])}
    raise ValueError("unknown fixture kind")


def build_vectors():
    cases = [("agent-basic", "agent", agent())]
    for seq in (23, 24, 256, 65536, 2**53 + 1):
        cases.append((f"agent-sequence-{seq}", "agent", agent(seq)))
    maximum = agent(2**63 - 1)
    h = maximum["header"]
    h["environment"], h["credentialVersion"], h["bodyType"] = "e" * 64, str(2**63 - 1), "a" * 93 + ".v1"
    h["resource"]["instanceId"], h["resource"]["walletId"] = "i" * 128, "w" * 128
    maximum["agentId"] = "a" * 128
    maximum["replay"].update(messageId="m" * 128, sessionId="s" * 128, issuedAt="253402300799998", expiry="253402300799999")
    maximum["request"].update(requestId="r" * 128, idempotencyKey="k" * 256)
    cases.extend([
        ("agent-max-bounds", "agent", maximum),
        ("owner-instance-genesis", "owner", owner()),
        ("owner-wallet-next", "owner", owner(scope="wallet", sequence=24)),
        ("owner-max-sequence", "owner", owner(scope="wallet", sequence=2**63 - 1)),
        ("recovery-wallet", "recovery", owner("recovery", "wallet", 2)),
        ("recovery-instance", "recovery", owner("recovery")),
        ("peer-policy-instance", "peer", peer()),
        ("peer-local-wallet", "peer", peer("wallet", "local")),
    ])
    signature = bytes(range(64))  # Public synthetic shape, NOT a valid signature.
    vectors = []
    for name, kind, m in cases:
        fields = message_map(kind, m)
        encoded = cbor(fields)
        domain = DOMAINS[kind]
        vectors.append({"name": name, "kind": kind, "input": copy.deepcopy(m), "signatureHex": signature.hex(),
                        "messageCborHex": encoded.hex(), "signedCborHex": cbor({1: fields, 2: signature}).hex(),
                        "signingHashHex": hashlib.sha256(domain.encode("ascii") + encoded).hexdigest()})
    # This valid CBOR sentinel is NOT a valid application Message. It fixes all
    # six domain prefixes without inventing reserved Audit/Policy body schemas.
    sentinel = cbor({1: 0})
    return {
        "formatVersion": 1,
        "profile": "RFC8949-length-first/no-float/no-tag/v1",
        "hashRule": "SHA-256(ASCII(domain) || canonical_message_bytes); no delimiter; no signature",
        "integerInputs": "decimal strings in fixture JSON only; CBOR unsigned integers on wire",
        "vectors": vectors,
        "domainSentinels": [{"domain": d, "cborHex": sentinel.hex(), "hashHex": hashlib.sha256(d.encode("ascii") + sentinel).hexdigest()} for d in DOMAINS.values()],
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="explicitly replace the reviewed expected vector file")
    args = parser.parse_args()
    self_check()
    expected = build_vectors()
    if args.write:
        DESTINATION.write_text(json.dumps(expected, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"Wrote {len(expected['vectors'])} message vectors and {len(expected['domainSentinels'])} domain sentinels.")
    else:
        if json.loads(DESTINATION.read_text(encoding="utf-8")) != expected:
            raise SystemExit("Vector mismatch: investigate; do not silently regenerate v1 expectations.")
        print(f"Verified {len(expected['vectors'])} message vectors and {len(expected['domainSentinels'])} domain sentinels.")
