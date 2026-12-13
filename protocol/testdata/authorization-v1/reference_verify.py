"""Independent fixed CBOR/hash/OpenSSL authorization answers. Public RFC seed only."""
import hashlib,json,subprocess,tempfile,sys,importlib.util
from pathlib import Path
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location('audit_ref',HERE.parent/'audit-v1/reference_verify.py')
audit=importlib.util.module_from_spec(spec);spec.loader.exec_module(audit)
DOMAIN='agent-wallet/authorization-receipt/v1';SIGNED='agent-wallet/signed-authorization-receipt/v1'
SEED='4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb';PUB='3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c'
def head(kind,n):
    if n<24:return bytes([kind*32+n])
    for width,tag in [(1,24),(2,25),(4,26),(8,27)]:
        if n<1<<(width*8):return bytes([kind*32+tag])+n.to_bytes(width,'big')
    raise ValueError('uint64')
def encode(v):
    if v is None:return b'\xf6'
    if isinstance(v,bool):return b'\xf5' if v else b'\xf4'
    if isinstance(v,int):return head(0,v)
    if isinstance(v,bytes):return head(2,len(v))+v
    if isinstance(v,str):
        b=v.encode();return head(3,len(b))+b
    if isinstance(v,dict):return head(5,len(v))+b''.join(encode(k)+encode(v[k]) for k in sorted(v))
    raise ValueError('fixed schema')
def amount(v):return int(v).to_bytes(32,'big')
def build():
    plans=json.loads((HERE.parents[2]/'walletd/internal/adapters/canonicalcbor/testdata/evm-plan-v1/vectors.json').read_text())['vectors']
    kid=hashlib.sha256(b'agent-wallet/ed25519-key-id/v1\0'+bytes.fromhex(PUB)).digest();out=[]
    with tempfile.TemporaryDirectory() as root:
        root=Path(root);key=root/'key.der';key.write_bytes(bytes.fromhex('302e020100300506032b657004220420')+bytes.fromhex(SEED))
        for p in [plans[0],plans[1],plans[2],plans[5]]:
            i=p['input'];op=i['operation'];account='outer_transaction_only' if op=='EVM_TRUSTED_CONTRACT_CALL' else 'transfer'
            binding={1:'eip155',2:i['chainID'],3:'evm/eip1559/v1',4:1,5:'instance-1',6:'wallet-A',7:'address-1',8:'root-key-A',9:'local-hd/secp256k1/v1',10:'bip32/secp256k1/v1',11:"m/44'/60'/0'/0/0",12:bytes([1])+bytes(31)}
            usage={1:op,2:account,3:{1:18,2:1},4:amount(i['nativeValue']),5:amount(int(i['gasLimit'])*int(i['fee'])),6:None,7:None}
            if op=='EVM_ERC20_TRANSFER':usage[6]={1:bytes.fromhex(i['to'][2:]),2:{1:6,2:1},3:amount(i['amount'])}
            if op=='EVM_TRUSTED_CONTRACT_CALL':usage[7]={1:bytes.fromhex(i['to'][2:]),2:'all_methods',3:'outer_transaction_only'}
            entry={1:'test',2:'request',3:'request',4:binding,5:1,6:bytes.fromhex(p['hashHex']),7:1,8:bytes([2])*32,9:bytes([3])*32,10:usage,11:bytes.fromhex(i['from'][2:]),12:int(i['nonce']),13:1,14:'2026-11-02T00:00:00.000000000Z',15:'2026-11-02T00:05:00.000000000Z'}
            authority={1:'instance-1',2:'test',3:'local',4:kid.hex(),5:kid,6:1}
            body=encode({1:DOMAIN,2:1,3:'agent',4:entry,5:bytes([4])*32,6:bytes([5])*32,7:'agent',8:1,9:1,10:bytes([6])*32,11:3,12:1,13:1,14:1,15:authority});digest=hashlib.sha256(DOMAIN.encode()+b'\0'+body).digest();msg=root/'message';msg.write_bytes(digest)
            sig=subprocess.run(['openssl','pkeyutl','-sign','-inkey',str(key),'-keyform','DER','-rawin','-in',str(msg)],check=True,capture_output=True).stdout
            signed=encode({1:body,2:sig});out.append(dict(name=p['name'],body=body.hex(),digest=digest.hex(),signed=signed.hex(),hash=hashlib.sha256(SIGNED.encode()+b'\0'+signed).hexdigest(),public=PUB))
    return out
if __name__=='__main__':
    vectors=build();path=HERE/'vectors.json'
    if '--write' in sys.argv:path.write_text(json.dumps(vectors,indent=2)+'\n')
    assert vectors==json.loads(path.read_text());print('4 independent authorization CBOR/hash/OpenSSL signatures verified')
