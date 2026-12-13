"""Read-only independent Final Plan confirmation CBOR/SHA-256 reference."""
import hashlib
import importlib.util
import json
from pathlib import Path
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
SOURCE=ROOT/'walletd/internal/adapters/canonicalcbor/testdata/evm-plan-v1'
SPEC=importlib.util.spec_from_file_location('existing_plan_reference',SOURCE/'reference_verify.py')
PLAN=importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PLAN)
DOMAIN='agent-wallet/evm-final-plan-confirmation/v1'
def expected(v):
    plans=json.loads((SOURCE/'vectors.json').read_text())['vectors']
    source=next(p for p in plans if p['name']==v['plan'])
    plan=PLAN.encode(PLAN.wire(source['input']))
    assert plan.hex()==source['cborHex']
    raw=PLAN.encode({1:DOMAIN,2:v['environment'],3:v['instance'],4:v['wallet'],5:v['request'],6:plan,7:v['generation'],8:2,9:v['valid_until']})
    return raw.hex(),hashlib.sha256(DOMAIN.encode()+b'\0'+raw).hexdigest()
if __name__=='__main__':
    vectors=json.loads((HERE/'vectors.json').read_text())
    for v in vectors:
        assert expected(v)==(v['cbor'],v['hash']),v['name']
    print(f'transaction-confirmation-v1: {len(vectors)} independent vectors verified')
