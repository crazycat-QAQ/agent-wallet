# Local HD secp256k1 reference vectors

`vectors.json` contains public test data generated once with independent Python integer and curve arithmetic. These are project fixtures, separate from official RFC vectors and real transactions. Go tests and the read-only `reference_verify.py` pin the SHA-256 digest to `ab8b2c7a8870fdd6b80c3196f9e1ca5f33e883e974d793325e09afc8d845cd7a`. Verification never rewrites the expected answers.

- Seeds and paths come from or derive from cases 1 and 4 of the immutable [official BIP-32 fixtures](../../../../../tests/hdvectors/README.md). This directory adds signature results while leaving the source fixtures and manifest untouched.
- Eight cases cover hardened and mixed paths, common EVM paths, a zero digest, `n-1/n/n+1`, an all-`ff` digest and the paths from BIP-32 case 4. Both recovery bits 0 and 1 occur.
- The Python verifier uses HMAC-SHA256, bits2octets from [RFC 6979](https://www.rfc-editor.org/rfc/rfc6979.html#section-3.2), independent BIP-32 derivation, curve addition and multiplication, low-S normalization and the corresponding recovery-bit adjustment. It recomputes signatures and public keys, verifies signatures and checks public key recovery. It depends on neither Go nor Geth nor third-party Python packages. Its slow, variable-time arithmetic is suitable only for public test data. Never use it with wallet private keys.
- Tests for the CGO and pure Go production implementations use the same fixtures and verify signatures against the original digest. Before signing, the standard message representative `digest mod n` gives both Geth backends the same deterministic nonce input for very large digests. This step leaves ApprovedSigningInput unchanged and never hashes the message again.

Run `python3 -B reference_verify.py` in this directory. The check also runs as part of `make vectors-check`.
