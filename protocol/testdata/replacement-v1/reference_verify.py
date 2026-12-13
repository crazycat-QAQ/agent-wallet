"""Independent repair grants, signed request bodies and Device certificates."""
import hashlib,json,sys,tempfile,subprocess,importlib.util,copy
from pathlib import Path
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
def module(name,path):
    s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
base=module('auth_reference',HERE.parent/'authorization-v1/reference_verify.py')
reader=module('exposure_reference',HERE.parent/'exposure-v1/reference_verify.py')
GRANT='agent-wallet/nonce-repair-grant/v1';PREPARE='agent-wallet/replacement-prepare/v1';CERT='agent-wallet/replacement-certificate/v1';SIGNED='agent-wallet/signed-replacement-certificate/v1'
def hash_(domain,b):return hashlib.sha256(domain.encode()+b'\0'+b).digest()
def build():
    ref={1:'test',2:'instance-1',3:'wallet-A',4:'source'};kid=hashlib.sha256(b'agent-wallet/ed25519-key-id/v1\0'+bytes.fromhex(base.PUB)).digest();out=[]
    grants=[]
    for actor in ['owner','agent']:
        g={1:GRANT,2:1,3:ref,4:'grant-'+actor,5:bytes([1])*32,6:1,7:'FILL',8:{1:30000,2:base.amount(40),3:base.amount(10)},9:base.amount(5000000),10:3,11:{1:18,2:1},12:None if actor=='owner' else {1:'agent',2:1,3:1,4:bytes([6])*32},13:1793578800000}
        raw=base.encode(g);grants.append((g,hash_(GRANT,raw)));out.append(dict(type='grant',body=raw.hex(),hash=hash_(GRANT,raw).hex()))
    for kind in ['SPEEDUP','FILL']:
        intent={1:'agent-wallet/evm-transaction-intent/v1',2:1,3:'EVM_NATIVE_TRANSFER',4:{1:'eip155',2:'1',3:'evm/eip1559/v1',4:1,5:'instance-1',6:'wallet-A',7:'address-1'},5:{1:21000,2:base.amount(12),3:base.amount(2)},6:bytes([17])*20 if kind=='FILL' else bytes([34])*20,7:base.amount(0 if kind=='FILL' else 42),8:None,9:None}
        g,h=grants[0];body={1:PREPARE,2:1,3:ref,4:bytes([1])*32,5:1,6:kind,7:g[4] if kind=='FILL' else '',8:h if kind=='FILL' else bytes(32),9:base.encode(intent)};raw=base.encode(body);out.append(dict(type='prepare',body=raw.hex(),hash=hash_(PREPARE,raw).hex()))
    source=reader.decode(bytes.fromhex(json.loads((HERE.parent/'authorization-v1/vectors.json').read_text())[0]['body']))[4]
    with tempfile.TemporaryDirectory() as root:
        root=Path(root);key=root/'key.der';key.write_bytes(bytes.fromhex('302e020100300506032b657004220420')+bytes.fromhex(base.SEED))
        for repair in [False,True]:
            entry=copy.deepcopy(source);entry[2]='variant';entry[3]='variant';entry[6]=bytes([7])*32;entry[10][4]=base.amount(0 if repair else 42);entry[10][5]=base.amount(252000)
            if repair:entry[7]=0;entry[8]=bytes(32);entry[13]=2
            grant_hash=grants[0][1] if repair else bytes(32);previous=bytes(32);authorization=bytes(32)
            for seq,stage in [(1,'AUTHORIZATION'),(2,'EXPOSURE')]:
                body={1:CERT,2:1,3:stage,4:{**ref,4:'variant'},5:'FILL' if repair else 'SPEEDUP',6:'owner' if repair else 'agent',7:{1:entry,2:'NONCE_REPAIR_OWNER' if repair else 'VARIANT_AGENT',3:grant_hash if repair else None},8:'anchor',9:grant_hash,10:bytes(32) if repair else bytes([5])*32,11:1,12:0 if repair else 1,13:1,14:seq,15:'attempt' if stage=='EXPOSURE' else '',16:authorization if stage=='EXPOSURE' else bytes(32),17:f'2026-11-02T00:00:0{seq-1}.000000000Z'}
                raw=base.encode(body);digest=hash_(CERT,raw);event='variant-'+stage.lower();fields={1:'agent-wallet/critical-state-record/v1',2:1,3:'test',4:'instance-1',5:'wallet-A',6:'local',7:event,8:seq,9:previous,10:bytes(32),11:'AUTHORIZED' if seq==1 else 'EXPOSURE_LOCKED',12:'variant',13:seq,14:digest,15:kid,16:1,17:body[17]};critical=base.encode({1:fields,2:kid.hex(),3:bytes([8])*32});message=root/'message';message.write_bytes(hash_('agent-wallet/critical-state-record/v1',critical));sig=subprocess.run(['openssl','pkeyutl','-sign','-inkey',str(key),'-keyform','DER','-rawin','-in',str(message)],capture_output=True,check=True).stdout;device=base.encode({1:critical,2:sig});previous=hash_('agent-wallet/signed-critical-record/v1',device);signed=base.encode({1:raw,2:device});full=hash_(SIGNED,signed);authorization=full
                out.append(dict(type='certificate',body=raw.hex(),hash=digest.hex(),signed=signed.hex(),signedHash=full.hex(),public=base.PUB))
    return out
if __name__=='__main__':
    vs=build();path=HERE/'vectors.json'
    if '--write' in sys.argv:path.write_text(json.dumps(vs,indent=2)+'\n')
    assert vs==json.loads(path.read_text());print('8 independent repair/replacement grant, prepare and Device certificate vectors verified')
