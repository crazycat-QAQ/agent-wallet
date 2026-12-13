"""Read-only standard-library checks of public HD fixtures, not wallet code."""

import hashlib
import hmac
import json
from pathlib import Path
import re
import sys
import unicodedata


ROOT = Path(__file__).resolve().parents[1] / "testdata" / "v1"
MANIFEST_SHA256 = "d26ceed4992bc09885700a15172b5a9c9494941cef49958a11796e3aae5a73c4"
ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
CURVE_ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
FIELD_PRIME = 2**256 - 2**32 - 977


def require(condition, message):
    if not condition:
        raise ValueError(message)


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON key")
        result[key] = value
    return result


def load(raw):
    return json.loads(raw, object_pairs_hook=unique_object)


def verify_manifest():
    raw = (ROOT / "manifest.json").read_bytes()
    require(hashlib.sha256(raw).hexdigest() == MANIFEST_SHA256, "HD manifest changed")
    manifest = load(raw)
    require(manifest["suite_version"] == 1 and len(manifest["files"]) == 5, "suite changed")
    listed = {"manifest.json"}
    for entry in manifest["files"]:
        path = entry["path"]
        require(path not in listed and not Path(path).is_absolute() and ".." not in Path(path).parts,
                "invalid fixture path")
        listed.add(path)
        content = (ROOT / path).read_bytes()
        require(len(content) == entry["bytes"] and hashlib.sha256(content).hexdigest() == entry["sha256"],
                "HD fixture changed: " + path)
        source = manifest["sources"][entry["source"]]
        expected_url = f"{source['repository']}/blob/{source['revision']}/{entry['source_path']}"
        require(entry["source_url"] == expected_url, "inconsistent source URL")
    require(listed == {p.relative_to(ROOT).as_posix() for p in ROOT.rglob("*") if p.is_file()},
            "unlisted HD fixture")


def extract_bip32_source():
    # Parse the preserved source line by line, independently of the one-time
    # JSON extraction. Never regenerate expected answers during verification.
    result = {"vectors": [], "invalid_extended_keys": []}
    section = 0
    for line in (ROOT / "upstream/bip-0032.mediawiki").read_text().splitlines():
        heading = re.fullmatch(r"===Test vector ([1-5])===", line)
        if heading:
            section = int(heading[1])
            if section < 5:
                result["vectors"].append({"id": f"bip32-{section}", "nodes": []})
        elif line == "==Acknowledgements==":
            section = 0
        elif 0 < section < 5:
            vector = result["vectors"][-1]
            if line.startswith("Seed (hex): "):
                vector["seed_hex"] = line.removeprefix("Seed (hex): ")
            elif line.startswith("* Chain "):
                path = line.removeprefix("* Chain ").replace("<sub>H</sub>", "'")
                vector["nodes"].append({"path": path})
            elif line.startswith("** ext pub: "):
                vector["nodes"][-1]["xpub"] = line.removeprefix("** ext pub: ")
            elif line.startswith("** ext prv: "):
                vector["nodes"][-1]["xprv"] = line.removeprefix("** ext prv: ")
        elif section == 5 and line.startswith("* "):
            encoded, reason = line[2:].split(" (", 1)
            require(reason.endswith(")"), "invalid rejection source")
            number = len(result["invalid_extended_keys"]) + 1
            result["invalid_extended_keys"].append(
                {"id": f"bip32-5-{number:02}", "encoded": encoded, "reason": reason[:-1]})
    actual = load((ROOT / "bip32_vectors.json").read_bytes())
    require(result == actual, "BIP-32 extraction differs from unchanged source")
    require([len(v["nodes"]) for v in result["vectors"]] == [6, 6, 2, 3], "missing BIP-32 nodes")
    require(len(result["invalid_extended_keys"]) == 16, "missing BIP-32 rejections")
    return result


def extended_key(encoded):
    require(encoded and all(c in ALPHABET for c in encoded), "invalid base58 alphabet")
    value = 0
    for char in encoded:
        value = value * 58 + ALPHABET.index(char)
    raw = b"\0" * (len(encoded) - len(encoded.lstrip("1")))
    raw += value.to_bytes((value.bit_length() + 7) // 8, "big")
    require(len(raw) == 82, "invalid extended key length")
    payload, checksum = raw[:-4], raw[-4:]
    require(hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4] == checksum,
            "invalid extended key checksum")
    version, key = payload[:4], payload[45:]
    if version == bytes.fromhex("0488ade4"):
        require(key[0] == 0 and 0 < int.from_bytes(key[1:], "big") < CURVE_ORDER,
                "invalid private key or version")
    elif version == bytes.fromhex("0488b21e"):
        require(key[0] in (2, 3), "invalid compressed public key prefix")
        x = int.from_bytes(key[1:], "big")
        square = (pow(x, 3, FIELD_PRIME) + 7) % FIELD_PRIME
        require(x < FIELD_PRIME and pow(square, (FIELD_PRIME - 1) // 2, FIELD_PRIME) in (0, 1),
                "public key not on curve")
    else:
        raise ValueError("unknown extended key version")
    require(payload[4] != 0 or payload[5:13] == bytes(8), "invalid root metadata")
    return payload


def check_master(seed, encoded):
    key = extended_key(encoded)
    master = hmac.digest(b"Bitcoin seed", seed, "sha512")
    require(key[:13] == bytes.fromhex("0488ade4") + bytes(9), "not a mainnet root private key")
    require(key[13:45] == master[32:] and key[45:] == b"\0" + master[:32], "master HMAC differs")


def verify_bip39():
    vectors = load((ROOT / "upstream/trezor-vectors.json").read_bytes())
    require(len(vectors) == 10 and all(len(rows) == 24 for rows in vectors.values()), "BIP-39 coverage changed")
    words = (ROOT / "upstream/english.txt").read_text().splitlines()
    require(len(words) == len(set(words)) == 2048, "invalid English wordlist")
    counts = {12: 0, 18: 0, 24: 0}
    for language, rows in vectors.items():
        for entropy_hex, mnemonic, seed_hex, root_xprv in rows:
            entropy = bytes.fromhex(entropy_hex)
            seed = hashlib.pbkdf2_hmac("sha512", unicodedata.normalize("NFKD", mnemonic).encode(),
                                       b"mnemonicTREZOR", 2048, 64)
            require(seed == bytes.fromhex(seed_hex), "BIP-39 PBKDF2 answer differs")
            check_master(seed, root_xprv)
            if language == "english":
                entropy_bits = len(entropy) * 8
                checksum_bits = entropy_bits // 32
                checksum = hashlib.sha256(entropy).digest()[0] >> (8 - checksum_bits)
                packed = (int.from_bytes(entropy, "big") << checksum_bits) | checksum
                size = (entropy_bits + checksum_bits) // 11
                expected = " ".join(words[(packed >> (11 * i)) & 2047] for i in reversed(range(size)))
                require(expected == mnemonic, "English entropy/checksum/word indices differ")
                counts[size] += 1
    require(counts == {12: 8, 18: 8, 24: 8}, "English vector coverage changed")


def verify_bip32(suite):
    for vector in suite["vectors"]:
        parents = {}
        for node in vector["nodes"]:
            private, public = extended_key(node["xprv"]), extended_key(node["xpub"])
            require(private[4:45] == public[4:45], "public/private metadata differs")
            require(private[:4] == bytes.fromhex("0488ade4") and public[:4] == bytes.fromhex("0488b21e"),
                    "wrong fixture key kind")
            path = node["path"].split("/")
            require(path[0] == "m" and private[4] == len(path) - 1, "wrong path/depth")
            if len(path) == 1:
                check_master(bytes.fromhex(vector["seed_hex"]), node["xprv"])
            else:
                parent_private, parent_public = parents["/".join(path[:-1])]
                hardened = path[-1].endswith("'")
                index = int(path[-1].removesuffix("'")) | ((1 << 31) if hardened else 0)
                encoded_index = index.to_bytes(4, "big")
                data = parent_private[45:] if hardened else parent_public[45:]
                output = hmac.digest(parent_private[13:45], data + encoded_index, "sha512")
                scalar = (int.from_bytes(output[:32], "big") + int.from_bytes(parent_private[46:], "big")) % CURVE_ORDER
                require(int.from_bytes(output[:32], "big") < CURVE_ORDER and scalar != 0, "invalid child")
                require(private[13:45] == output[32:] and private[46:] == scalar.to_bytes(32, "big"),
                        "private child HMAC/scalar differs")
                fingerprint = hashlib.new("ripemd160", hashlib.sha256(parent_public[45:]).digest()).digest()[:4]
                require(private[5:9] == fingerprint and private[9:13] == encoded_index, "wrong parent/index")
            parents[node["path"]] = (private, public)
    for invalid in suite["invalid_extended_keys"]:
        try:
            extended_key(invalid["encoded"])
        except ValueError:
            continue
        raise ValueError("officially invalid extended key was accepted: " + invalid["id"])


def main():
    require(len(sys.argv) == 1, "read-only verifier has no update mode")
    verify_manifest()
    suite = extract_bip32_source()
    verify_bip39()
    verify_bip32(suite)
    print("Verified 240 BIP-39 Seed/master answers, 24 English entropy/mnemonic answers,")
    print("17 BIP-32 private derivations and 16 invalid encodings; upstream files unchanged.")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, OSError, TypeError) as error:
        sys.exit(str(error))
