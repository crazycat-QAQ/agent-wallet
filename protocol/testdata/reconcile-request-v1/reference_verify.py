import hashlib,json,pathlib,sys

def h(m,n):
 if n<24:return bytes([m*32+n])
 if n<256:return bytes([m*32+24,n])
 return bytes([m*32+25])+n.to_bytes(2,'big')
def enc(v):
 if isinstance(v,int):return h(0,v)
 if isinstance(v,str):
  b=v.encode();return h(3,len(b))+b
 if isinstance(v,bytes):return h(2,len(v))+v
 return h(5,len(v))+b''.join(enc(k)+enc(x) for k,x in sorted(v.items()))
d='agent-wallet/reconcile-request-body/v1'
b=enc(dict(enumerate([d,1,'test','instance-one','wallet-one','tx-one','reconcile-one',bytes([2])*32],1)))
v={'cbor':b.hex(),'hash':hashlib.sha256(d.encode()+b'\0'+b).hexdigest()};p=pathlib.Path(__file__).with_name('request.json')
if '--generate' in sys.argv:p.write_text(json.dumps(v,indent=2)+'\n')
else:assert json.loads(p.read_text())==v;print('independent reconcile request vector verified')
