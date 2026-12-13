# BroadcastReport v1

The canonical CBOR body has 13 required numbered keys. They encode the dedicated domain, version, environment, instance, wallet, request, ReportID, original PlanHash, nonce generation, signing attempt, outcome (`SUBMITTED`, `FAILED` or `TIMED_OUT`), explicit null or TxHash32, and a failure code from a closed set. The body digest is `SHA256(domain + NUL + body)` with domain `agent-wallet/broadcast-report/v1`. The Agent Request envelope signs the digest and uses the existing replay and idempotency checks. Reports are limited to 4096 bytes and cannot include raw transactions or free-form error messages.

All fields describe client observations. Even TxHash is an unverified hint. A report cannot establish execution, non-execution or finality, release quota or a nonce, advance a job, or trigger signing. Three independent Python CBOR and hash cases cover success, failure, timeout, null and the maximum generation value. The reference script is read-only by default.
