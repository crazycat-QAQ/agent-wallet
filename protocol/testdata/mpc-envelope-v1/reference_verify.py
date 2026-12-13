#!/usr/bin/env python3
"""Read-only Python CBOR/SHA-256 + OpenSSL verification of public MPC vectors."""
import hashlib
import json
import pathlib
import runpy
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent
ref = runpy.run_path(str(ROOT.parent / 'v1/reference/ed25519_reference.py'))
pairref = runpy.run_path(str(ROOT.parent / 'pairing-v1/reference_verify.py'))
public = pairref['public']


def cbor(x):
    if isinstance(x, bool):
        return b'\xf5' if x else b'\xf4'
    head = pairref['head']
    if type(x) is int:
        return head(0, x)
    if isinstance(x, str):
        raw = x.encode()
        return head(3, len(raw)) + raw
    if isinstance(x, bytes):
        return head(2, len(x)) + x
    if isinstance(x, list):
        return head(4, len(x)) + b''.join(map(cbor, x))
    if isinstance(x, dict):
        pairs = sorted(((cbor(k), cbor(v)) for k, v in x.items()), key=lambda p: (len(p[0]), p[0]))
        return head(5, len(pairs)) + b''.join(k + v for k, v in pairs)
    raise TypeError('unsupported public fixture value')


def verify():
    vectors = json.loads((ROOT / 'vectors.json').read_text())['vectors']
    with tempfile.TemporaryDirectory(prefix='walletd-public-mpc-vectors-') as tmp:
        folder = pathlib.Path(tmp)
        for v in vectors:
            key = ref['KEYS'][v['key_index']]
            header = public(v['input'])
            raw = cbor(header)
            payload = bytes.fromhex(v['payload_hex'])
            assert raw.hex() == v['header_hex'], v['name']
            digest = hashlib.sha256(header[1].encode() + b'\x00' + raw).digest()
            assert digest.hex() == v['header_hash_hex'], v['name']
            assert header[9] == hashlib.sha256(b'agent-wallet/mpc-payload/v1\x00' + payload).digest()
            assert header[10] == len(payload)
            assert header[4][5] == hashlib.sha256(b'agent-wallet/ed25519-key-id/v1\x00' + bytes.fromhex(key['publicKeyHex'])).digest()
            private = folder / 'rfc8032-public-test-seed.der'
            private.write_bytes(bytes.fromhex('302e020100300506032b657004220420' + key['seedHex']))
            message = folder / 'digest.bin'
            message.write_bytes(digest)
            sig = ref['run']('pkeyutl', '-sign', '-rawin', '-inkey', private, '-keyform', 'DER', '-in', message)
            assert sig.hex() == v['signature_hex'], v['name']
            wire = cbor({1: 'agent-wallet/mpc-envelope/v1', 2: 1, 3: raw, 4: payload, 5: sig})
            assert wire.hex() == v['envelope_hex'], v['name']
    print('Verified', len(vectors), 'independent MPC header/payload/Ed25519/envelope vectors')


if __name__ == '__main__':
    verify()
