# Public Taurus CMP test fixtures

`public-primes.json` comes from the Paillier and Pedersen unit tests in the pinned Taurus repository. The test shares use private scalars from the public polynomial `f(x)=7+3x`. Every number here is public and for testing only. Production Keygen draws from the upstream cryptographic random source.

The files `v0.7.0-alpha/config-a.cbor` and `config-b.cbor` in the same directory contain the original Config.MarshalBinary output for these two public samples at tag `v0.7.0-alpha-2025-01-28`. Their SHA-256 digests, in order, are `98deb8b18680e5df7c8aa5e1f51e69c7517458e5cc15d4acb99d087d1b0add0d` and `492beb9396c318c4386802a76f35de3daa97efcf46601703c0e605687d15e9e9`. Regression tests check both the native bytes emitted by the current implementation and the public results after recovery. The production wrapper separately binds the protocol, pinned commit, encoding version and local node identity.

`verify_fingerprint.py` uses the project’s independent curve arithmetic for tests to compute the root public key and public configuration ID for the two public shares. See the [upstream fixture source](https://github.com/taurushq-io/multi-party-sig/tree/d489e309bba491d9cfb565dee14d76900948e497/pkg).

The original Seal implementation generated `recovery-v1-a.bin` using only this directory’s public primes and test shares. The fixture uses CREATE1, W1, the local role, a session ID of ab repeated 32 times, timestamp 25 and a test recovery key of 32 bytes of 0x0b. Its SHA-256 digest is `65eabf9bc40aff58d30844e7de6aa0f8fb47e4370b632daa8188554e5ace24d3`. The [recovery test](../recovery_test.go) uses it to verify that later versions can restore the full Config.
