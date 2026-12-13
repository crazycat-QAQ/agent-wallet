#!/usr/bin/env python3
"""Independent CBOR/SHA256 reference for frozen public pairing v1 bodies."""
import hashlib, json, pathlib, sys
ROOT=pathlib.Path(__file__).resolve().parent

def head(major,n):
    if n<24:return bytes([(major<<5)|n])
    for size,tag in [(1,24),(2,25),(4,26),(8,27)]:
        if n<1<<(8*size):return bytes([(major<<5)|tag])+n.to_bytes(size,'big')
    raise ValueError('integer overflow')
def cbor(x):
    if type(x) is int:return head(0,x)
    if isinstance(x,str):
        b=x.encode();return head(3,len(b))+b
    if isinstance(x,bytes):return head(2,len(x))+x
    if isinstance(x,list):return head(4,len(x))+b''.join(map(cbor,x))
    if isinstance(x,dict):
        pairs=sorted(((cbor(k),cbor(v)) for k,v in x.items()),key=lambda p:(len(p[0]),p[0]))
        return head(5,len(pairs))+b''.join(k+v for k,v in pairs)
    raise ValueError(type(x))
def public(x):
    if isinstance(x,dict):
        if set(x)=={'$bytes'}:return bytes.fromhex(x['$bytes'])
        return {int(k):public(v) for k,v in x.items()}
    if isinstance(x,list):return list(map(public,x))
    return x

def verify():
    vectors=json.loads((ROOT/'vectors.json').read_text())['vectors']
    for v in vectors:
        body=public(v['input']);raw=cbor(body)
        assert raw.hex()==v['wire_hex'],v['name']
        digest=hashlib.sha256(body[1].encode()+b'\x00'+raw).hexdigest()
        assert digest==v['hash_hex'],v['name']
        devices=body[3] if body[1].endswith('/pairing-session/v1') else body
        positions=(7,8) if body[1].endswith('/wallet-peer-binding/v1') else (5,6)
        for k in positions:
            d=devices[k]
            assert hashlib.sha256(b'agent-wallet/ed25519-key-id/v1\x00'+d[4]).digest()==d[5]
        if body[1].endswith('/pairing-session/v1') and body[4]!=bytes(32):
            a=body[3];assert body[4]==hashlib.sha256(a[1].encode()+b'\x00'+cbor(a)).digest()
    print('Verified',len(vectors),'independent pairing bodies and domain hashes')
if __name__=='__main__':verify()
