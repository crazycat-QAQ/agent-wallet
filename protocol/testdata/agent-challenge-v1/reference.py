"""Independent reference, public RFC 8032 fixtures only. Default verifies the checked-in file."""
import base64
import hashlib
import json
from pathlib import Path
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
sys.path.insert(0, str(HERE.parent / "v1/reference"))
from ed25519_reference import KEYS, cbor, run


def vector(purpose, domain, application=None):
    k = KEYS[1]
    pub = bytes.fromhex(k["publicKeyHex"])
    kid = hashlib.sha256(b"agent-wallet/ed25519-key-id/v1\0" + pub).digest()
    issued = 1700000000000
    nonce = bytes(range(32))
    message = {1: domain, 2: 1, 3: purpose, 4: "test", 5: "A", 6: kid, 7: nonce,
               8: issued, 9: issued + 60000}
    if application:
        message[10] = application
    raw = cbor.cbor(message)
    digest = hashlib.sha256(domain.encode() + raw).digest()
    with tempfile.TemporaryDirectory() as td:
        key, data = Path(td)/"rfc.der", Path(td)/"hash"
        key.write_bytes(bytes.fromhex("302e020100300506032b657004220420" + k["seedHex"]))
        data.write_bytes(digest)
        signature = run("pkeyutl","-sign","-rawin","-keyform","DER","-inkey",key,"-in",data)
    return dict(domain=domain,purpose=purpose,environment="test",instance="A",application=application,
                publicKey=pub.hex(),keyId=kid.hex(),nonce=nonce.hex(),issued=issued,expires=issued+60000,
                cbor=raw.hex(),sha256=digest.hex(),signature=signature.hex())


vectors = [vector("binding.claim","agent-wallet/agent-binding-claim/v1","bind-W1"),
           vector("wallet.discovery","agent-wallet/agent-discovery/v1")]
v = vectors[1]
header = dict(version=1,environment=v["environment"],instance_id=v["instance"],key_id=v["keyId"],
              challenge=base64.b64encode(bytes.fromhex(v["nonce"])).decode(),observed_at=v["issued"]+1)
chain = dict(namespace="eip155",chain_id="8453",profile_id="evm/eip1559/v1",rules_version=1,
             fee_contract="additive-rollup/estimate/v1",native_unit=dict(decimals=18,version="1"),
             tokens=[dict(contract="0x"+"11"*20,unit=dict(decimals=6,version="1"))])
wallet = dict(wallet_id="W1",mode="mpc_2of2",agent_id="agent-1",credential_version="1",binding_version="1",
              policy_version="1",actions=["address.derive","wallet.read"],chains=[chain])
projections = [
    dict(name="verified-empty",ok=True,response=dict(header,wallets=[])),
    dict(name="bound-W1",ok=True,response=dict(header,wallets=[wallet])),
    dict(name="multiple-wallets",ok=False,response=dict(header,wallets=[wallet,dict(wallet,wallet_id="W2")])),
    dict(name="wrong-instance",ok=False,response=dict(header,instance_id="B",wallets=[])),
    dict(name="private-field",ok=False,response=dict(header,wallets=[dict(wallet,key_ref="internal")]))]
path = HERE / "discovery.json"
if sys.argv[1:] == ["--write"]:
    path.write_text(json.dumps(projections,indent=2)+"\n")
else:
    assert json.loads(path.read_text()) == projections

path = HERE / "vectors.json"
if sys.argv[1:] == ["--write"]:
    path.write_text(json.dumps(vectors,indent=2)+"\n")
else:
    assert json.loads(path.read_text()) == vectors
