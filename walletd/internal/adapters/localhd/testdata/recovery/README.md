# Local HD Recovery Package v1

These fixtures document the [internal Local HD recovery package encoding](../../recovery_encoding.go). Its scope excludes the Agent protocol and full instance backups. The decoder rejects unknown versions or profiles, oversized fields, truncation and trailing bytes. It never guesses an older format.

## Cryptographic profile

The `xchacha20poly1305-hkdf-sha256/raw32/v1` profile uses a high-entropy 32-byte Recovery Key under the Owner’s independent control. GenerateKey draws from the system CSPRNG. Version 1 accepts no ordinary recovery password. It neither pads nor hashes text into a key and never reuses the Owner signing key, the online IDK or the WDK. Password protection would require a separately versioned profile with a memory-hard KDF.

Each package uses a fresh random 16-byte Package ID, 32-byte salt, 24-byte wrap nonce, 24-byte payload nonce and 32-byte backup data encryption key (DEK). XChaCha20-Poly1305 encrypts the payload with that independent DEK. HKDF-SHA256 Extract and Expand derive the wrapping key from the Recovery Key with Info fixed to `walletd/local-hd/recovery-wrap-key/v1`. Production uses the pinned x/crypto primitives.

See [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869.html) and the [XChaCha construction draft](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha-03). The latter is an archived draft with no RFC status.

## Byte layout

A package may occupy up to 16 KiB. All integers are big-endian. Text consists of a U16 byte length and the corresponding ASCII bytes. Each field is limited to 256 bytes. The domain limits for identifiers and Environment are 128 bytes and 64 bytes, respectively.

```text
Header:
  ASCII("walletd/local-hd/recovery\0")
  U32(version=1)
  Text(profile), Text(packageId), Text(createdAt)
  Text(sourceInstanceId), Text(walletId), Text(keyRef), Text(environment)
  Text(backendId), Text(curve), Text(wordlist), Text(normalizationProfile)
  U32(mnemonicEncodingVersion=1)
  rootCompressedPublicKey[33], chainCode[32], hasPassphrase[1] (0/1)
  salt[32], wrapNonce[24], payloadNonce[24]
wrappedDEK[48]
U32(payloadCiphertextLength) (16..8192)
payloadCiphertext[exact length]
```

The writer encodes 16 random bytes as a lowercase hexadecimal Package ID. The decoder accepts a valid opaque token up to 128 bytes. Creation time must already be canonical UTC RFC3339Nano at decode time. Inspect parses structure only. Its output establishes neither authenticity nor backup health. AEAD authenticates the public metadata. The recovery API requires an independently supplied expected identity. Never treat Inspect output as a trusted wallet registration.

```text
payloadAAD = ASCII("walletd/local-hd/recovery-payload/v1\0") || Header
wrapAAD    = ASCII("walletd/local-hd/recovery-dek/v1\0") || Header
             || SHA256(payloadCiphertext)
```

The wrapped DEK binds the payload hash, preventing swaps of DEKs and payloads under the same Recovery Key. The two AEAD operations use distinct domains. Nonces and salt are public. Keep keys and payload secrets private.

Encode the payload only in controlled memory as `ASCII("walletd/local-hd/recovery-material/v1\0") || seed[64] || U16(entropyLength) || entropy[16/32] || U32(passphraseLength) || NFKD-passphrase[0..4096]`. An empty passphrase has length zero. Its presence must agree exactly with the header flag. The package stores no mnemonic string.

After AEAD decryption, the application’s Verify operation must regenerate the words from entropy, derive the seed again and check the normalized passphrase, full root public key and chain code. Successful decryption alone is insufficient.

## Public reference answers

`vectors.json` contains independent project fixtures for this package format. The two cases use the public 12-word BIP-39 zero-entropy example with an empty passphrase and with TREZOR. Both use the date 2026-10-23. The package sizes are 571 and 577 bytes, respectively. All test keys and pseudorandom sequences are exclusive to the public fixtures. Production exposes no equivalent input.

Go and Python both pin the SHA-256 digest to `71e8ec8795c75422622b3904e4a8d11087ac773561d3cd05ad308a5a57621839`. The read-only `reference_verify.py` uses the Python standard library and the project’s independent public curve reference. It recomputes BIP-39, the root identity, HKDF, HChaCha/ChaCha20, Poly1305 and the entire package without calling Go or x/crypto or rewriting results. Use its variable-time arithmetic only with public test data. The verifier runs as part of `make vectors-check`.
