# Owner task interoperability vectors

`reference_verify.py` independently verifies the canonical CBOR bodies and digests for [original v1](vectors.json), [protected](protected-v1.json) and [sealed](sealed-v1.json) tasks. The `hpke-vector.json` file contains both recipients’ details, HPKE info, ciphertexts, public test plaintexts and the task digest for the same CREATE1.

Run `node hpke_reference.mjs` in this directory for a read-only check. Go tests decrypt the vectors for both nodes and verify their identities. The fixed ephemeral private keys are public test fixtures only. Production encryption uses fresh, independent cryptographic randomness for each operation.
