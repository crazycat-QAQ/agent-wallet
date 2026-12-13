"""Public fixture math only; independent read-only wire/HKDF/XChaCha/Poly1305 check."""
import hashlib
import hmac
import importlib.util
import json
from pathlib import Path
import struct

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("curve_reference", HERE.parent / "secp256k1/reference_verify.py")
curve = importlib.util.module_from_spec(spec)
spec.loader.exec_module(curve)


def require(value):
    if not value:
        raise ValueError("recovery reference mismatch")


def quarter(x, a, b, c, d):
    def rol(v, n):
        return ((v << n) | (v >> (32-n))) & 0xffffffff
    x[a] = (x[a]+x[b]) & 0xffffffff; x[d] = rol(x[d] ^ x[a], 16)
    x[c] = (x[c]+x[d]) & 0xffffffff; x[b] = rol(x[b] ^ x[c], 12)
    x[a] = (x[a]+x[b]) & 0xffffffff; x[d] = rol(x[d] ^ x[a], 8)
    x[c] = (x[c]+x[d]) & 0xffffffff; x[b] = rol(x[b] ^ x[c], 7)


def rounds(state):
    x = list(state)
    for _ in range(10):
        for indexes in ((0,4,8,12),(1,5,9,13),(2,6,10,14),(3,7,11,15),
                        (0,5,10,15),(1,6,11,12),(2,7,8,13),(3,4,9,14)):
            quarter(x, *indexes)
    return x


def seal(key, nonce, plain, aad):
    prefix = list(struct.unpack("<4I", b"expand 32-byte k")) + list(struct.unpack("<8I", key))
    h = rounds(prefix + list(struct.unpack("<4I", nonce[:16])))
    subkey = [h[i] for i in (0,1,2,3,12,13,14,15)]
    def block(counter):
        state = prefix[:4] + subkey + [counter, 0] + list(struct.unpack("<2I", nonce[16:]))
        return struct.pack("<16I", *[(a+b) & 0xffffffff for a,b in zip(state, rounds(state))])
    encrypted = bytearray()
    for offset in range(0, len(plain), 64):
        encrypted.extend(a ^ b for a,b in zip(plain[offset:offset+64], block(offset//64+1)))
    encrypted = bytes(encrypted)
    mac = aad + bytes((-len(aad)) % 16) + encrypted + bytes((-len(encrypted)) % 16)
    mac += struct.pack("<QQ", len(aad), len(encrypted))
    poly = block(0)[:32]
    r = int.from_bytes(poly[:16], "little") & 0x0ffffffc0ffffffc0ffffffc0fffffff
    accumulator = 0
    for offset in range(0, len(mac), 16):
        accumulator = ((accumulator + int.from_bytes(mac[offset:offset+16]+b"\1", "little"))*r) % (2**130-5)
    tag = ((accumulator+int.from_bytes(poly[16:], "little")) % 2**128).to_bytes(16, "little")
    return encrypted+tag


def text(value):
    raw = value.encode()
    return struct.pack(">H", len(raw))+raw


def answer(row):
    entropy = bytes.fromhex(row["entropy_hex"])
    phrase = row["passphrase"]
    words = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
    seed = hashlib.pbkdf2_hmac("sha512", words.encode(), b"mnemonic"+phrase.encode(), 2048, 64)
    master = hmac.digest(b"Bitcoin seed", seed, "sha512")
    public = curve.compressed(curve.mul(int.from_bytes(master[:32], "big")))
    require(entropy == bytes(16))
    random = bytes.fromhex(row["random_hex"])
    recovery_key = bytes.fromhex(row["recovery_key_hex"])
    header = b"walletd/local-hd/recovery\0" + struct.pack(">I", 1)
    fields = ["xchacha20poly1305-hkdf-sha256/raw32/v1", random[:16].hex(), "2026-10-23T00:00:00Z",
              "hd-instance", "hd-wallet", "hd-key", "test", "local-hd/secp256k1/v1", "secp256k1", "english", "nfkd-15-17-stable/v1"]
    header += b"".join(text(v) for v in fields) + struct.pack(">I", 1)
    header += public + master[32:] + bytes([bool(phrase)]) + random[16:96]
    plain = b"walletd/local-hd/recovery-material/v1\0" + seed + struct.pack(">H", len(entropy)) + entropy
    plain += struct.pack(">I", len(phrase.encode())) + phrase.encode()
    ciphertext = seal(random[96:], random[72:96], plain, b"walletd/local-hd/recovery-payload/v1\0"+header)
    prk = hmac.digest(random[16:48], recovery_key, "sha256")
    wrapkey = hmac.digest(prk, b"walletd/local-hd/recovery-wrap-key/v1\1", "sha256")
    wrapped = seal(wrapkey, random[48:72], random[96:], b"walletd/local-hd/recovery-dek/v1\0"+header+hashlib.sha256(ciphertext).digest())
    return seed, public, master[32:], header+wrapped+struct.pack(">I", len(ciphertext))+ciphertext


def main():
    raw = HERE.joinpath("vectors.json").read_bytes()
    # Go pins the same digest. No generation/update mode exists in this verifier.
    require(hashlib.sha256(raw).hexdigest() == "71e8ec8795c75422622b3904e4a8d11087ac773561d3cd05ad308a5a57621839")
    rows = json.loads(raw)
    require(len(rows) == 2)
    for row in rows:
        seed, public, chain, packet = answer(row)
        require(seed.hex() == row["seed_hex"] and public.hex() == row["public_key_hex"] and chain.hex() == row["chain_code_hex"])
        require(packet.hex() == row["package_hex"])
    print("Verified two fixed recovery packages: independent BIP-39/root/HKDF/XChaCha20-Poly1305/wire answers.")


if __name__ == "__main__":
    main()
