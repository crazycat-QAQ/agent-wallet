#!/usr/bin/env python3
"""Read-only verification of the frozen peer-control public byte protocol."""
import hashlib,json,pathlib,runpy
root=pathlib.Path(__file__).resolve().parent
ref=runpy.run_path(str(root.parent/'pairing-v1'/'reference_verify.py'))
vs=json.loads((root/'vectors.json').read_text())['vectors']
for v in vs:
    b=ref['public'](v['input']);raw=ref['cbor'](b)
    assert raw.hex()==v['wire_hex'],v['name']
    assert hashlib.sha256(b[1].encode()+b'\x00'+raw).hexdigest()==v['hash_hex'],v['name']
    assert b[2]==1
    if v['kind']=='certificate':
        for k in (5,6):
            d=b[k]
            assert hashlib.sha256(b'agent-wallet/ed25519-key-id/v1\x00'+d[4]).digest()==d[5]
active=ref['public'](vs[3]['input'])
assert active[9].hex()==vs[2]['hash_hex']
print('Verified',len(vs),'independent peer command/record/certificate vectors')
