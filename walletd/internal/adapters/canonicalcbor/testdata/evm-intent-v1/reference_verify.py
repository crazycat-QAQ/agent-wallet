#!/usr/bin/env python3
"""Independent stdlib-only canonical CBOR + SHA256 transaction Intent answers."""
import hashlib,json,pathlib,sys
HERE=pathlib.Path(__file__).resolve().parent
DOMAIN='agent-wallet/evm-transaction-intent/v1'
def head(major,n):
    if n<24:return bytes([(major<<5)|n])
    for size,tag in [(1,24),(2,25),(4,26),(8,27)]:
        if n<1<<(8*size):return bytes([(major<<5)|tag])+n.to_bytes(size,'big')
    raise ValueError('integer overflow')
def cbor(v):
    if v is None:return b'\xf6'
    if isinstance(v,int):return head(0,v)
    if isinstance(v,bytes):return head(2,len(v))+v
    if isinstance(v,str):b=v.encode();return head(3,len(b))+b
    if isinstance(v,dict):
        pairs=sorted([(cbor(k),cbor(x)) for k,x in v.items()],key=lambda p:(len(p[0]),p[0]))
        return head(5,len(pairs))+b''.join(k+x for k,x in pairs)
    raise ValueError(type(v))
def answer(v):
    scope={1:'eip155',2:'1',3:'evm/eip1559/v1',4:1,5:'instance',6:'wallet',7:'address'}
    fees={1:int(v['gas']),2:int(v['fee']).to_bytes(32,'big'),3:int(v['tip']).to_bytes(32,'big')}
    body={1:DOMAIN,2:1,3:v['kind'],4:scope,5:fees,6:bytes.fromhex(v['to']),7:int(v['amount']).to_bytes(32,'big'),8:None if v['token'] is None else bytes.fromhex(v['token']),9:None if v['data'] is None else bytes.fromhex(v['data'])}
    encoded=cbor(body)
    return {**v,'encoded':encoded.hex(),'hash':hashlib.sha256(DOMAIN.encode()+b'\x00'+encoded).hexdigest()}
def inputs():
    base=dict(gas='100000',fee='10',tip='1',to='02'*20,amount='100',token=None,data=None)
    return [dict(base,name='native',kind='EVM_NATIVE_TRANSFER'),dict(base,name='erc20-large',kind='EVM_ERC20_TRANSFER',amount=str(2**255+123),gas=str(2**53+1),token='03'*20),dict(base,name='contract-short',kind='EVM_TRUSTED_CONTRACT_CALL',data='deadbeef'),dict(base,name='contract-empty',kind='EVM_TRUSTED_CONTRACT_CALL',data='')]
expected=[answer(v) for v in inputs()]
if sys.argv[1:]==['--write']:(HERE/'vectors.json').write_text(json.dumps(expected,indent=2)+'\n')
else:
    assert json.loads((HERE/'vectors.json').read_text())==expected
    print('EVM Intent independent CBOR/SHA256: 4 vectors PASS')
