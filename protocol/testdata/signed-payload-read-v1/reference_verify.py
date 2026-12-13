import hashlib,json,pathlib,sys

def head(m,n):
 if n<24:return bytes([m*32+n])
 if n<256:return bytes([m*32+24,n])
 return bytes([m*32+25])+n.to_bytes(2,'big')
def enc(v):
 if isinstance(v,int):return head(0,v)
 if isinstance(v,str):
  b=v.encode();return head(3,len(b))+b
 if isinstance(v,bytes):return head(2,len(v))+v
 return head(5,len(v))+b''.join(enc(k)+enc(x) for k,x in sorted(v.items()))
domain='agent-wallet/signed-payload-read-body/v1'
b=enc(dict(enumerate([domain,1,'test','instance-one','wallet-one','tx-one','read-one',bytes([1])*32],1)))
v={'cbor':b.hex(),'hash':hashlib.sha256(domain.encode()+b'\0'+b).hexdigest()};p=pathlib.Path(__file__).with_name('read.json')
if '--generate' in sys.argv:p.write_text(json.dumps(v,indent=2)+'\n')
else:assert json.loads(p.read_text())==v;print('independent signed-payload-read vector verified')
