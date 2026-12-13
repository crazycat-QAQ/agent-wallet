"""Independent CBOR/hash/OpenSSL fixtures; RFC public test seed only. Read-only default."""
import hashlib,json,subprocess,tempfile,sys
from pathlib import Path
sys.dont_write_bytecode=True
sys.path.insert(0,str(Path(__file__).resolve().parent.parent/'transaction-abort-v1'))
from reference_verify import encode
HERE=Path(__file__).resolve().parent
DOMAIN='agent-wallet/audit-event/v1'
SIGNED='agent-wallet/signed-audit-event/v1'
SEED=bytes.fromhex('9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60')
PUB=bytes.fromhex('d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a')
def build():
    kid=hashlib.sha256(b'agent-wallet/ed25519-key-id/v1\0'+PUB).digest()
    out=[];previous=bytes(32)
    with tempfile.TemporaryDirectory() as root:
        root=Path(root);key=root/'key.der';key.write_bytes(bytes.fromhex('302e020100300506032b657004220420')+SEED)
        for i,role in enumerate(['local','local','policy']):
            seq=i+1 if role=='local' else 1
            prior=previous if seq>1 else bytes(32)
            body=encode({1:DOMAIN,2:1,3:'test',4:'instance',5:'wallet',6:role,7:f'event-{i+1}',8:seq,9:prior,10:previous if role=='policy' else bytes(32),11:'AUTHORIZED',12:'request',13:3,14:bytes([1])*32,15:kid,16:1,17:'2026-11-02T00:00:00.000000000Z'})
            digest=hashlib.sha256(DOMAIN.encode()+b'\0'+body).digest();msg=root/'message';msg.write_bytes(digest)
            sig=subprocess.run(['openssl','pkeyutl','-sign','-inkey',str(key),'-keyform','DER','-rawin','-in',str(msg)],capture_output=True,check=True).stdout
            signed=encode({1:body,2:sig});previous=hashlib.sha256(SIGNED.encode()+b'\0'+signed).digest()
            out.append(dict(body=body.hex(),digest=digest.hex(),signed=signed.hex(),hash=previous.hex(),public=PUB.hex(),seed=SEED.hex()))
    return out
if __name__=='__main__':
    vectors=build();path=HERE/'vectors.json'
    if '--write' in sys.argv:path.write_text(json.dumps(vectors,indent=2)+'\n')
    assert vectors==json.loads(path.read_text())
    print('3 independent audit CBOR/hash/OpenSSL signatures verified')
