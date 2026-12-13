"""Independent public bootstrap body vectors; default checks, --write creates.

Reuses the independent Python CBOR primitive, never invokes Go. Owner key is
the public RFC 8032 test-1 key. Existing envelope fixtures remain unchanged.
"""
import argparse
import hashlib
import json
import sys
from pathlib import Path

sys.dont_write_bytecode = True
from messages_reference import cbor, self_check

DEST = Path(__file__).resolve().parent.parent / "instance_init_v1.json"
PUBLIC = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"


def vectors():
    self_check()
    result = []
    for role in ("local", "policy"):
        for env in ("test", "production"):
            body = {1: 1, 2: "instance-1", 3: "init-1", 4: role, 5: env,
                    6: bytes.fromhex(PUBLIC), 7: 1}
            wire = cbor(body)
            result.append({"instanceId": "instance-1", "operationId": "init-1",
                           "nodeRole": role, "environment": env, "ownerPublicKey": PUBLIC,
                           "cborHex": wire.hex(),
                           "hashHex": hashlib.sha256(b"agent-wallet/instance-init-intent/v1" + wire).hexdigest()})
    return json.dumps(result, indent=2) + "\n"


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    expected = vectors()
    if args.write:
        DEST.write_text(expected)
    else:
        assert DEST.read_text() == expected, "bootstrap vectors changed"
    print("4 independent bootstrap body vectors verified")
