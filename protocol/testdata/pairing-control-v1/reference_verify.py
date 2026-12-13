#!/usr/bin/env python3
"""Read-only verification of public pairing control bodies; no Go dependency."""
import hashlib,json,pathlib,runpy
root=pathlib.Path(__file__).resolve().parent
reference=runpy.run_path(str(root.parent/'pairing-v1'/'reference_verify.py'))
vectors=json.loads((root/'vectors.json').read_text())['vectors']
for v in vectors:
    body=reference['public'](v['input']);raw=reference['cbor'](body)
    assert raw.hex()==v['wire_hex'],v['name']
    assert hashlib.sha256(body[1].encode()+b'\x00'+raw).hexdigest()==v['hash_hex'],v['name']
print('Verified',len(vectors),'independent pairing control bodies')
