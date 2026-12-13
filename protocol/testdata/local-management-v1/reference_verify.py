"""Independent stdlib-only canonical CBOR/SHA256 public management vector."""
import hashlib, json, pathlib, sys

def head(m, n):
    if n < 24: return bytes([m * 32 + n])
    if n < 256: return bytes([m * 32 + 24, n])
    if n < 65536: return bytes([m * 32 + 25]) + n.to_bytes(2, 'big')
    return bytes([m * 32 + 26]) + n.to_bytes(4, 'big')

def enc(v):
    if isinstance(v, int): return head(0,v)
    if isinstance(v, str):
        b=v.encode(); return head(3,len(b))+b
    if isinstance(v, bytes): return head(2,len(v))+v
    return head(5,len(v))+b''.join(enc(k)+enc(x) for k,x in sorted(v.items()))

domain='agent-wallet/local-management-body/v1'
values=[domain,1,'wallet.create','test','instance-one','','owner-create','creation-one','input-00000000000000000000000001',0,0,'',bytes(33),bytes(32),bytes(32),bytes(32),'']
cases={'create':dict(enumerate(values,1))}
listing=list(values);listing[2]='wallet.admin.list';listing[6]='owner-list';listing[7]='';listing[8]=''
cases['list']=dict(enumerate(listing,1));cases['list'][18]='wallet-before';cases['list'][19]=2
for name,fields in cases.items():
    b=enc(fields)
    v={'cbor':b.hex(),'hash':hashlib.sha256(domain.encode()+b'\0'+b).hexdigest()}
    p=pathlib.Path(__file__).with_name(name+'.json')
    if '--generate' in sys.argv: p.write_text(json.dumps(v,indent=2)+'\n')
    else: assert json.loads(p.read_text())==v
if '--generate' not in sys.argv: print('local-management-v1 independent vectors verified')
