# Identity proof and replay vectors

The [shared v1 fixtures](../../../../../protocol/testdata/v1/README.md) include ProofHash, the replay caller and RequestHash, and their reference scripts. Application tests read the shared files directly so Go and TypeScript use one set of expected values. This directory keeps no separate copies of those JSON files or scripts.

From the repository root, run `make vectors-check`. For individual checks, run authentication_reference.py or replay_reference.py in `protocol/testdata/v1/reference/`.
