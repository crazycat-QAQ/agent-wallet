"""Offline public-fixture reference, Python stdlib only. NEVER wallet code.

Independent, variable-time test math checks SEC1 points and legacy Keccak-256
addresses. Reuses the existing public secp/BIP32 reference; never calls Geth or
production code. Default is read-only; --write only creates reviewed answers.
"""
import argparse
import hashlib
import hmac
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
INTERNAL = Path(__file__).resolve().parents[5]
SPEC = importlib.util.spec_from_file_location(
    "public_secp_reference", INTERNAL / "adapters/localhd/testdata/secp256k1/reference_verify.py")
SECP = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SECP)

# Keccak-f[1600] standard round constants/rotation offsets; test-only reference.
RC = (0x1, 0x8082, 0x800000000000808A, 0x8000000080008000,
      0x808B, 0x80000001, 0x8000000080008081, 0x8000000000008009,
      0x8A, 0x88, 0x80008009, 0x8000000A, 0x8000808B,
      0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
      0x8000000000008002, 0x8000000000000080, 0x800A,
      0x800000008000000A, 0x8000000080008081, 0x8000000000008080,
      0x80000001, 0x8000000080008008)
ROT = ((0, 36, 3, 41, 18), (1, 44, 10, 45, 2),
       (62, 6, 43, 15, 61), (28, 55, 25, 21, 56), (27, 20, 39, 8, 14))
MASK = 2**64 - 1


def rol(n, bits):
    return ((n << bits) | (n >> ((64-bits) % 64))) & MASK


def permute(a):
    for rc in RC:
        c = [a[x] ^ a[x+5] ^ a[x+10] ^ a[x+15] ^ a[x+20] for x in range(5)]
        d = [c[(x-1) % 5] ^ rol(c[(x+1) % 5], 1) for x in range(5)]
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5*((2*x+3*y) % 5)] = rol(a[x+5*y] ^ d[x], ROT[x][y])
        for x in range(5):
            for y in range(5):
                a[x+5*y] = b[x+5*y] ^ ((~b[(x+1) % 5+5*y]) & b[(x+2) % 5+5*y])
        a[0] ^= rc


def keccak256(data):
    rate = 136
    padded = bytearray(data)
    padded.append(0x01)  # legacy Keccak, NOT SHA3's 0x06 suffix
    padded.extend(bytes((-len(padded)) % rate))
    padded[-1] |= 0x80
    a = [0] * 25
    for offset in range(0, len(padded), rate):
        for lane in range(rate // 8):
            a[lane] ^= int.from_bytes(padded[offset+8*lane:offset+8*lane+8], "little")
        permute(a)
    return b"".join(lane.to_bytes(8, "little") for lane in a)[:32]


def row(name, scalar, expected=None, seed=None, path=None):
    point = SECP.mul(scalar)
    raw = point[0].to_bytes(32, "big") + point[1].to_bytes(32, "big")
    address = keccak256(raw)[12:].hex()
    if expected is not None:
        assert address == expected, "published address answer differs"
    result = {"name": name, "compressedHex": SECP.compressed(point).hex(),
              "uncompressedHex": "04" + raw.hex(), "address": "0x" + address}
    if seed is not None:
        root = hmac.digest(b"Bitcoin seed", seed, "sha512")
        result.update(seedHex=seed.hex(), path=path,
                      rootPublicKeyHex=SECP.compressed(SECP.mul(int.from_bytes(root[:32], "big"))).hex(),
                      rootChainCodeHex=root[32:].hex())
    return result


def vectors():
    # Public historical scalar/address pairs, never real wallet credentials.
    result = [
        row("geth-v1.17.7", int("289c2857d4598e37fb9647507e47a309d6133539bf21a8b9cb6df88fd5232032", 16), "970e8128ab834e8eac17ab8e3812f010678cf791"),
        row("ethereum-tests-cow", int("c85ef7d79691fe79573b1a7064c19c1a9819ebdbd1faaab1a8ec92344438aaf4", 16), "cd2a3d9f938e13cd947ec05abc7fe734df8dd826"),
        row("ethereum-tests-horse", int("c87f65ff3f271bf5dc8643484f66b200109caffe4bf98c4cb393dc35740b28c0", 16), "13978aee95f38490e9769c39b2773ed763d9cd5f"),
        row("generator", 1, "7e5f4552091a69125d5dfcb7b8c2659029395bdf"),
        row("negated-generator", SECP.N-1),
    ]
    corpus = json.loads((INTERNAL.parent / "tests/hdvectors/testdata/v1/bip32_vectors.json").read_text())
    seed = bytes.fromhex(corpus["vectors"][1]["seed_hex"])
    for path in ("m/0", "m/0/2147483647'/1", "m/44'/60'/0'/0/0"):
        result.append(row("bip32-2:"+path, SECP.child_private(seed, path), seed=seed, path=path))
    return {"version": 1, "vectors": result}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    assert keccak256(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    assert keccak256(b"abc").hex() == "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
    assert keccak256(b"abc") != hashlib.sha3_256(b"abc").digest()
    expected = vectors()
    destination = HERE / "vectors.json"
    if args.write:
        destination.write_text(json.dumps(expected, indent=2) + "\n", encoding="utf-8")
    else:
        assert json.loads(destination.read_text(encoding="utf-8")) == expected, "public address vectors changed; investigate"
    print("Verified 8 independent public-key/EVM-address vectors")
