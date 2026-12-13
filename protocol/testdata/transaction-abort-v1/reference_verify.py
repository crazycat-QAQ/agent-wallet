"""Offline independent, fixed-schema CBOR and SHA-256 reference. Read only."""
import hashlib
import json
from pathlib import Path
DOMAIN = "agent-wallet/evm-transaction-abort/v1"
def head(major, n):
    if n < 24:
        return bytes([major * 32 + n])
    for a, size in ((24,1),(25,2),(26,4),(27,8)):
        if n < 1 << (size*8):
            return bytes([major*32+a])+n.to_bytes(size,"big")
    raise ValueError("uint64")
def encode(v):
    if isinstance(v, int):
        return head(0,v)
    if isinstance(v, str):
        raw=v.encode(); return head(3,len(raw))+raw
    if isinstance(v, bytes):
        return head(2,len(v))+v
    if isinstance(v, dict):
        return head(5,len(v))+b"".join(encode(k)+encode(v[k]) for k in sorted(v))
    raise ValueError("fixed schema")
def expected(v):
    raw=encode({1:DOMAIN,2:v["environment"],3:v["instance"],4:v["wallet"],5:v["request"],6:bytes.fromhex(v["plan_hash"]),7:v["generation"],8:v["job_version"],9:v["reason"]})
    return raw.hex(),hashlib.sha256(DOMAIN.encode()+b"\0"+raw).hexdigest()
if __name__=="__main__":
    vectors=json.loads(Path(__file__).with_name("vectors.json").read_text())
    for v in vectors:
        raw,digest=expected(v)
        assert (raw,digest)==(v["cbor"],v["hash"]),v["name"]
    print(f"transaction-abort-v1: {len(vectors)} independent vectors verified")
