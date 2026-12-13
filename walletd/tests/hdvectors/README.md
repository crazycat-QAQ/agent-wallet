# Immutable public HD reference fixtures

This package holds public standards fixtures and test helpers only. Never add real wallet material. Architecture tests check that no internal production layer imports test packages.

## Sources and scope

- BIP-39 uses the reference implementation named by the specification, [Trezor python-mnemonic v0.21](https://github.com/trezor/python-mnemonic/tree/d4b106cdec196202d44628026fcb8fedc8ea50c1) at commit `d4b106cdec196202d44628026fcb8fedc8ea50c1`. The original vectors.json, English word list and MIT LICENSE are unchanged. The 240 vectors cover 10 languages with 24 cases each. Every seed uses the upstream passphrase `TREZOR`.
- The [BIP-32 specification](https://github.com/bitcoin/bips/blob/c0644a054fd1568ecbfc9c2b656ad5200b16ff74/bip-0032.mediawiki) is preserved byte for byte at commit `c0644a054fd1568ecbfc9c2b656ad5200b16ff74` under BSD-2-Clause. The extracted fixtures include 17 path nodes from vectors 1–4 and all 16 invalid encodings from vector 5. Extraction changes only the path marker `<sub>H</sub>` to the ASCII `'` used by the project. All expected keys retain their original values.
- The [manifest](testdata/v1/manifest.json) records the source, commit, license, byte count and SHA-256 for upstream files and extracted results. Go and Python also pin the SHA-256 of the manifest itself. Tests never download, modify or regenerate answers. Review source provenance and compatibility before changing the corpus. Do not rewrite v1 answers to fit the implementation.
- Production supports English mnemonics of 12 or 24 words and generates 24 words for new wallets. The eight English 18-word cases test the upstream library only. Other languages exercise independent seed verification and seed-to-root-key comparisons only.

## Verification

Run this command from the repository root or walletd directory.

```sh
make hd-vectors-check
```

CI also runs this check as a dependency of `make vectors-check`. The Go tests embed the same fixtures that Python reads from disk. The Python verifier has no update mode.

- Go tests check 24 English entropy-to-mnemonic-to-seed cases, recovery of the original entropy including leading zeros, and the exact word list. They verify the root xprv for all 240 reference seeds and check xprv, xpub, non-hardened public derivation and encoding round trips for 17 BIP-32 paths.
- The Python standard-library reference verifies 240 NFKD/PBKDF2 seeds and root HMACs and 24 English entropy, checksum and word-index cases. It parses the specification independently to check the completeness of the JSON extraction. It checks 17 private derivations using HMAC and scalar arithmetic, parent fingerprints, indices and Base58Check metadata. It rejects all 16 invalid encodings. For non-hardened private derivations, Python uses the official parent public key as HMAC input. It does not implement secp256k1 public key multiplication. Go checks public derivation against the full set of official xpub answers.

## Known limits of the upstream extended key parser

`hdkeychain.NewKeyFromString` v2.0.1 rejects eight of the invalid encodings. It accepts the following eight examples even though all are **invalid** under BIP-32.

| Case IDs | Missing validation |
| --- | --- |
| bip32-5-01, 02 | Version bytes disagree with the public or private key type |
| bip32-5-07, 08 | Root depth is 0 but the parent fingerprint is nonzero |
| bip32-5-09, 10 | Root depth is 0 but the child index is nonzero |
| bip32-5-11, 12 | Unknown extended key version |

Go’s `TestOfficialBIP32InvalidExtendedKeyCharacterization` records the parser’s actual behavior and detects any additional invalid encodings it starts accepting. The strict Python reference rejects all 16.

The wallet offers no raw seed, xprv or xpub import. It derives a seed from a verified mnemonic, then generates keys with the standard Derive operation. This parser limitation therefore does not block verification of the official derivation vectors. Any future encoded-key import must independently validate version and type, root metadata, curve points and scalar ranges in a controlled adapter. A successful parse alone establishes neither validity nor authorization. Keep the official counterexamples intact.

For original license texts and attribution, see [THIRD_PARTY_NOTICES.md](../../THIRD_PARTY_NOTICES.md).
