# Reconcile request v1

Canonical map keys 1..8: domain `agent-wallet/reconcile-request-body/v1`, uint
version 1, environment, instance, wallet, original request ID, operation ID,
PlanHash bstr(32). All mandatory, bounded 4096 bytes, canonical exact re-encoding.
Digest SHA256(UTF8(domain) || NUL || canonical body); original unchanged Agent
Request uses transaction.reconcile.v1. Receipt, success, finality, RPC URL and
client-selected expected transaction hash are not accepted. The trusted expected
hash is loaded from walletd's signed public anchor; uncertain unsigned-output
states may instead use the existing bounded sender/nonce scan.

ACK consumes authenticated intent; RPC and actual convergence are resumable
stages using the same original reference. Caller authorization is revalidated
inside each observation/finality transaction, including after RPC work. This
does not create a signer, Gate, first broadcast or automatic scheduled poller.
reference_verify.py is independent Python stdlib canonical CBOR/SHA256.
