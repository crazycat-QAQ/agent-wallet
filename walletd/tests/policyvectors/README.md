# Public policy manifest fixtures

This test-only package loads the repository’s [Policy Manifest v1 fixtures](../../../protocol/testdata/policy-manifest-v1/README.md). Independent Python and OpenSSL tools produced the expected CBOR, hashes and signatures. The loader converts the JSON inputs to domain types. It never computes expected values with the production codec.

The fixtures store integers as decimal strings and public bytes as hexadecimal. All Owner and Agent private key seeds are public RFC 8032 test data. Architecture tests enforce the rule that production code cannot import test packages.
