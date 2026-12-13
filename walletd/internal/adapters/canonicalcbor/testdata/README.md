# Canonical encoding vectors

The [shared v1 fixtures](../../../../../protocol/testdata/v1/README.md) include canonical messages, instance initialization and routine credential rotation. Go and TypeScript tests read the same expected values directly. This directory keeps no separate copies of those JSON files or scripts.

From the repository root, run `make vectors-check` for the full suite or `python3 -B protocol/testdata/v1/reference/verify.py` for the independent check. The shared reference explains large integers, hash prefixes, synthetic and real signatures, and the stage at which each invalid input must fail.
