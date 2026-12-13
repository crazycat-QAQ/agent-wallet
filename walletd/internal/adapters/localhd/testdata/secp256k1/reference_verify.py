"""Read-only public-fixture checks. Slow, variable-time test math; never wallet code."""

import hashlib
import hmac
import json
from pathlib import Path
import sys


N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
P = 2**256 - 2**32 - 977
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)


def require(condition):
    if not condition:
        raise ValueError("public secp256k1 fixture mismatch")


def add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    x, y = a
    u, v = b
    if x == u and (y + v) % P == 0:
        return None
    slope = ((3*x*x) * pow(2*y, -1, P) if a == b else (v-y) * pow(u-x, -1, P)) % P
    r = (slope*slope-x-u) % P
    return r, (slope*(x-r)-y) % P


def mul(scalar, point=G):
    result = None
    while scalar:
        if scalar & 1:
            result = add(result, point)
        point = add(point, point)
        scalar >>= 1
    return result


def compressed(point):
    return bytes([2 + (point[1] & 1)]) + point[0].to_bytes(32, "big")


def child_private(seed, path):
    material = hmac.digest(b"Bitcoin seed", seed, "sha512")
    private, chain = int.from_bytes(material[:32], "big"), material[32:]
    require(0 < private < N and path.startswith("m/"))
    for component in path.split("/")[1:]:
        hardened = component.endswith("'")
        index = int(component.removesuffix("'")) | (2**31 if hardened else 0)
        data = b"\0" + private.to_bytes(32, "big") if hardened else compressed(mul(private))
        material = hmac.digest(chain, data + index.to_bytes(4, "big"), "sha512")
        left = int.from_bytes(material[:32], "big")
        require(left < N)
        private, chain = (private + left) % N, material[32:]
        require(private != 0)
    return private


def sign(private, digest):
    # RFC 6979 section 3.2, HMAC-SHA256 and secp256k1 bits2octets.
    z = int.from_bytes(digest, "big") % N
    data = private.to_bytes(32, "big") + z.to_bytes(32, "big")
    value, key = bytes([1])*32, bytes(32)
    key = hmac.digest(key, value + b"\0" + data, "sha256")
    value = hmac.digest(key, value, "sha256")
    key = hmac.digest(key, value + b"\1" + data, "sha256")
    value = hmac.digest(key, value, "sha256")
    while True:
        value = hmac.digest(key, value, "sha256")
        nonce = int.from_bytes(value, "big")
        if 0 < nonce < N:
            point = mul(nonce)
            r = point[0] % N
            s = (pow(nonce, -1, N) * (z + r*private)) % N
            if r and s:
                require(point[0] < N)  # These fixed fixtures use recovery IDs 0/1.
                recovery = point[1] & 1
                if s > N // 2:
                    s, recovery = N-s, recovery ^ 1
                return r.to_bytes(32, "big") + s.to_bytes(32, "big") + bytes([recovery])
        key = hmac.digest(key, value + b"\0", "sha256")
        value = hmac.digest(key, value, "sha256")


def verify_and_recover(digest, signature, expected):
    r, s = int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:64], "big")
    require(0 < r < N and 0 < s <= N//2 and signature[64] in (0, 1))
    y = pow((r*r*r+7) % P, (P+1)//4, P)
    if y & 1 != signature[64]:
        y = P-y
    require((y*y-r*r*r-7) % P == 0)
    z = int.from_bytes(digest, "big") % N
    public = mul(pow(r, -1, N), add(mul(s, (r, y)), mul((-z) % N)))
    require(compressed(public) == expected)
    point = add(mul(z*pow(s, -1, N) % N), mul(r*pow(s, -1, N) % N, public))
    require(point is not None and point[0] % N == r)


def main():
    require(len(sys.argv) == 1)
    raw = Path(__file__).with_name("vectors.json").read_bytes()
    require(hashlib.sha256(raw).hexdigest() == "ab8b2c7a8870fdd6b80c3196f9e1ca5f33e883e974d793325e09afc8d845cd7a")
    suite = json.loads(raw)
    require(suite["version"] == 1 and len(suite["vectors"]) == 8)
    for row in suite["vectors"]:
        private = child_private(bytes.fromhex(row["seed_hex"]), row["path"])
        digest = bytes.fromhex(row["digest_hex"])
        public = bytes.fromhex(row["public_key_hex"])
        signature = bytes.fromhex(row["signature_hex"])
        require(len(digest) == 32 and compressed(mul(private)) == public)
        require(sign(private, digest) == signature)
        verify_and_recover(digest, signature, public)
    print("Verified eight fixed BIP-32/RFC6979/low-S/recovery answers independently of Go/Geth.")


if __name__ == "__main__":
    main()
