# Offline audit fixtures

These two datasets use disposable identities, a temporary wallet database and a simulated EVM chain. They exercise opposite outcomes for a payment and cancellation sharing nonce 9. Treat every key, signature and address here as public test material.

Each directory pairs an account transcript with independently pinned public verification inputs. The verifier checks the authorization chain, both transaction histories, the winning receipt and the final charge. It also rejects altered evidence.

Run from `walletd/`.

```sh
go test -count=1 ./internal/bootstrap/composition -run '^TestReleaseW1OfflineAudit$'
```
