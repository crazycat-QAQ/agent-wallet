"""Independent fixed exposure/settlement answers; public RFC8032 key only."""
import hashlib,json,subprocess,tempfile,sys,importlib.util
from pathlib import Path
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location('authorization_ref',HERE.parent/'authorization-v1/reference_verify.py');auth=importlib.util.module_from_spec(spec);spec.loader.exec_module(auth)
DOMAIN='agent-wallet/exposure-receipt/v1';SIGNED='agent-wallet/signed-exposure-receipt/v1';SETTLE='agent-wallet/finalized-settlement/v1'
def decode(raw):
    pos=0
    def one():
        nonlocal pos
        b=raw[pos];pos+=1;major=b>>5;ai=b&31
        if b==246:return None
        if b==244:return False
        if b==245:return True
        n=ai
        if ai>=24:
            width={24:1,25:2,26:4,27:8}[ai];n=int.from_bytes(raw[pos:pos+width],'big');pos+=width
        if major==0:return n
        if major in (2,3):
            out=raw[pos:pos+n];pos+=n;return out.decode() if major==3 else out
        if major==5:return {one():one() for _ in range(n)}
        raise ValueError('fixed schema')
    result=one();assert pos==len(raw);return result
def build():
    sources=json.loads((HERE.parent/'authorization-v1/vectors.json').read_text());out=[]
    with tempfile.TemporaryDirectory() as root:
        root=Path(root);key=root/'key.der';key.write_bytes(bytes.fromhex('302e020100300506032b657004220420')+bytes.fromhex(auth.SEED))
        for i,v in enumerate(sources):
            source=decode(bytes.fromhex(v['body']));entry=source[4]
            body=auth.encode({1:DOMAIN,2:1,3:entry,4:bytes.fromhex(v['hash']),5:'attempt',6:'local_hd',7:None,8:2,9:4,10:source[15],11:'2026-11-02T00:00:01.000000000Z'});digest=hashlib.sha256(DOMAIN.encode()+b'\0'+body).digest();msg=root/'message';msg.write_bytes(digest)
            sig=subprocess.run(['openssl','pkeyutl','-sign','-inkey',str(key),'-keyform','DER','-rawin','-in',str(msg)],check=True,capture_output=True).stdout;signed=auth.encode({1:body,2:sig});h=hashlib.sha256(SIGNED.encode()+b'\0'+signed).digest()
            success=i!=1;gas=min(int.from_bytes(entry[10][5],'big'),21000)
            evm={1:bytes([9])*32,2:{1:42,2:bytes([7])*32},3:{1:44,2:bytes([8])*32},4:success,5:gas.to_bytes(32,'big'),6:entry[10][4] if success else bytes(32),7:entry[10][6] is not None and success}
            settlement=auth.encode({1:SETTLE,2:1,3:entry[1],4:entry[4][5],5:entry[4][6],6:entry[2],7:entry[6],8:h,9:evm,10:3,11:'2026-11-02T00:00:02.000000000Z'})
            out.append(dict(name=v['name'],body=body.hex(),digest=digest.hex(),signed=signed.hex(),hash=h.hex(),public=auth.PUB,settlement=settlement.hex(),settlementHash=hashlib.sha256(SETTLE.encode()+b'\0'+settlement).hexdigest()))
    return out
if __name__=='__main__':
    vs=build();path=HERE/'vectors.json'
    if '--write' in sys.argv:path.write_text(json.dumps(vs,indent=2)+'\n')
    assert vs==json.loads(path.read_text());print('4 independent exposure signatures and finalized settlement encodings verified')
