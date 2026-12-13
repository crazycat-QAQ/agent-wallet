"""Independent nonce-group finality and read-only observation encodings."""
import hashlib,json,sys,importlib.util
from pathlib import Path
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
s=importlib.util.spec_from_file_location('auth_reference',HERE.parent/'authorization-v1/reference_verify.py');base=importlib.util.module_from_spec(s);s.loader.exec_module(base)
FINAL='agent-wallet/nonce-group-finality/v1';OBS='agent-wallet/chain-observation/v1'
def encode(v):
    if isinstance(v,list):return base.head(4,len(v))+b''.join(encode(x) for x in v)
    if isinstance(v,dict):return base.head(5,len(v))+b''.join(encode(k)+encode(v[k]) for k in sorted(v))
    return base.encode(v)
def build():
    p=json.loads((HERE.parents[2]/'walletd/internal/adapters/canonicalcbor/testdata/evm-plan-v1/vectors.json').read_text())['vectors'][0]
    slot={1:'test',2:'instance-1',3:'wallet-A',4:'eip155',5:'1',6:bytes([17])*20,7:0,8:1,9:'request'};ref={1:'test',2:'instance-1',3:'wallet-A',4:'request'}
    execution={1:bytes([9])*32,2:{1:42,2:bytes([7])*32},3:{1:44,2:bytes([8])*32},4:True,5:base.amount(21000),6:base.amount(42),7:False}
    out=[]
    for external in [False,True]:
        resolution={1:ref,2:bytes([6])*32,3:'EXPOSURE_LOCKED',4:2,5:'EXECUTED'}
        d={1:FINAL,2:1,3:slot,4:1,5:ref,6:bytes.fromhex(p['cborHex']),7:None if external else ref,8:execution,9:[] if external else [resolution],10:2,11:1,12:'2026-11-02T00:00:00.000000000Z',13:'2026-11-02T00:00:02.000000000Z'}
        raw=encode(d);out.append(dict(kind='finality',body=raw.hex(),hash=hashlib.sha256(FINAL.encode()+b'\0'+raw).hexdigest()))
    d={1:OBS,2:1,3:slot,4:'UNKNOWN',5:'NOT_OBSERVED',6:{1:44,2:bytes([8])*32},7:{1:0,2:bytes(32)},8:{1:0,2:bytes(32)},9:bytes(32),10:'2026-11-02T00:00:01.000000000Z'};raw=encode(d);out.append(dict(kind='observation',body=raw.hex(),hash=hashlib.sha256(OBS.encode()+b'\0'+raw).hexdigest()));return out
if __name__=='__main__':
    vs=build();path=HERE/'vectors.json'
    if '--write' in sys.argv:path.write_text(json.dumps(vs,indent=2)+'\n')
    assert vs==json.loads(path.read_text());print('3 independent nonce group finality/observation vectors verified')
