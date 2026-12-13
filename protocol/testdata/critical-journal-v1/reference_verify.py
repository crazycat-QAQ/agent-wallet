"""Independent critical-record CBOR/hash/OpenSSL reference; public RFC seeds only."""
import hashlib,json,subprocess,tempfile,sys,importlib.util
from pathlib import Path
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location('audit_ref',HERE.parent/'audit-v1/reference_verify.py')
audit=importlib.util.module_from_spec(spec);spec.loader.exec_module(audit)
DOMAIN='agent-wallet/critical-state-record/v1';SIGNED='agent-wallet/signed-critical-record/v1'
SEEDS=['4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb','c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7']
PUBS=['3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c','fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025']
def kid(pub):return hashlib.sha256(b'agent-wallet/ed25519-key-id/v1\0'+bytes.fromhex(pub)).digest()
def build():
    audits=json.loads((HERE.parent/'audit-v1/vectors.json').read_text());out=[];previous=bytes(32)
    with tempfile.TemporaryDirectory() as root:
        root=Path(root)
        for i,source in enumerate(audits):
            role='local' if i<2 else 'policy';seq=i+1 if i<2 else 1;k=1 if i==1 else 0;version=2 if i==1 else 1
            fields={1:DOMAIN,2:1,3:'test',4:'instance',5:'wallet',6:role,7:f'event-{i+1}',8:seq,9:previous if seq>1 else bytes(32),10:bytes(32),11:'AUTHORIZED',12:'request',13:3,14:bytes([1])*32,15:kid(PUBS[k]),16:version,17:'2026-11-02T00:00:00.000000000Z'}
            body=audit.encode({1:fields,2:kid(PUBS[0]).hex(),3:bytes.fromhex(source['hash'])});digest=hashlib.sha256(DOMAIN.encode()+b'\0'+body).digest()
            key=root/'key.der';key.write_bytes(bytes.fromhex('302e020100300506032b657004220420')+bytes.fromhex(SEEDS[k]));msg=root/'message';msg.write_bytes(digest)
            sig=subprocess.run(['openssl','pkeyutl','-sign','-inkey',str(key),'-keyform','DER','-rawin','-in',str(msg)],check=True,capture_output=True).stdout
            signed=audit.encode({1:body,2:sig});previous=hashlib.sha256(SIGNED.encode()+b'\0'+signed).digest();out.append(dict(body=body.hex(),digest=digest.hex(),signed=signed.hex(),hash=previous.hex(),public=PUBS[k]))
    return out
if __name__=='__main__':
    vs=build();path=HERE/'vectors.json'
    if '--write' in sys.argv:path.write_text(json.dumps(vs,indent=2)+'\n')
    assert vs==json.loads(path.read_text())
    print('3 independent critical-record CBOR/hash/OpenSSL signatures verified')
