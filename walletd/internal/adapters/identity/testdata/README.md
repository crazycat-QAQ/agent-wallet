# Ed25519 vectors

The [shared v1 fixtures](../../../../../protocol/testdata/v1/README.md) contain three public RFC test key sets, 14 real signatures and the reference scripts. Production builds exclude this data. Never use public test seeds for production identities.

Run `python3 -B protocol/testdata/v1/reference/ed25519_reference.py` from the repository root to verify the signatures independently. Run `make vectors-check` to check all shared fixtures. The Go known-answer test for RFC TEST 1 covers the empty input that OpenSSL cannot handle here. The tests cross-check signatures for all 14 protocol digests.
