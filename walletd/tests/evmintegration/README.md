# In-memory EVM integration tests

`make evm-integration` uses `evm.mod/evm.sum` with the same module identity,
Go toolchain and pinned Geth version as production. Extra dependencies are
Geth's full test node only, not walletd runtime imports. The source is the
`evmintegration`-tagged `_test.go` in bootstrap/composition, so normal walletd
builds, default Go module inventory and cross builds remain unchanged.

A memory-only Geth SimulatedBackend executes real walletd signed Type-2
transactions (chain ID 1 test instance, explicitly Osaka without later Bogota
storage repricing, 1 wei base/miner fee). Genesis funds only the real API-derived
source and preinstalls a small test ERC20 transfer/approve runtime plus trusted
test contracts. The token implements balances, allowances, insufficient balance
revert and real Transfer/Approval LOG3 events; it is NOT a product token.
The trusted entry contract records custom-method, fallback and receive execution,
and performs a real nested CALL to an independently checked callee. Token approve
requires explicit Owner all-method trust and is accounted as an outer call,
without inventing an ordinary token-transfer quota guarantee.
Ordinary token whitelisting and later trust revocation both reject new approve
requests before Gate. After revocation the fixture checks that the old lease
is locked, then unlocks the current wallet version with a fresh Owner command
so the second rejection exercises the policy itself. Revoking local trust
is separately checked to leave the
already executed on-chain allowance intact.

Owner/Agent signed management, actual encrypted wallet materials, real private
signer/Gate, Raw ciphertext/readback and owned RPC verifier/Finality/settlement
are used. The test client, not walletd, sends to the backend; walletd consumes
actual headers, signed txs, receipts, logs, nonces and balances through its
configured read-only HTTP adapter. Native recipient balance, token recipient
storage, allowance, contract entry/callee storage and reverted token state are
checked independently.

No production dependency, real network, product key or persistent blockchain
is introduced. All backend state is destroyed after the test. To refresh this
runtime after a production dependency change, review alternate mod/sum diff and
rerun the test; do not silently run `-mod=mod` in the normal target.
