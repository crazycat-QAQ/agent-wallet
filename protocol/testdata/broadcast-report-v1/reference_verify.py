"""Independent fixed BroadcastReport CBOR/hash answers. Read-only by default."""
import hashlib,json,sys,importlib.util
from pathlib import Path
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location('auth_ref',HERE.parent/'authorization-v1/reference_verify.py');ref=importlib.util.module_from_spec(spec);spec.loader.exec_module(ref)
DOMAIN='agent-wallet/broadcast-report/v1'
def build():
    out=[]
    for i,(kind,reason,has_hash) in enumerate([('SUBMITTED','NONE',True),('FAILED','DESTINATION_REJECTED',True),('TIMED_OUT','UNKNOWN',False)]):
        body=ref.encode({1:DOMAIN,2:1,3:'test',4:'instance',5:'wallet',6:'request',7:f'report-{i+1}',8:bytes([1])*32,9:1 if i<2 else (1<<63)-1,10:'attempt',11:kind,12:bytes([2])*32 if has_hash else None,13:reason})
        out.append(dict(body=body.hex(),hash=hashlib.sha256(DOMAIN.encode()+b'\0'+body).hexdigest()))
    return out
if __name__=='__main__':
    vs=build();path=HERE/'vectors.json'
    if '--write' in sys.argv:path.write_text(json.dumps(vs,indent=2)+'\n')
    assert vs==json.loads(path.read_text());print('3 independent broadcast observation CBOR/hash vectors verified')
