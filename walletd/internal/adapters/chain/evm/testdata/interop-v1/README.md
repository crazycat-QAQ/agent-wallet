# EVM interoperability vectors v1

The independent reference uses **ethers 6.17.0**. The original local run on 2026-10-28 used Node.js 22.23.1 and npm 10.9.8. Initial comparisons used Go 1.26.10 and Geth v1.17.7. See [go.mod](../../../../../../go.mod) for the current walletd toolchain and dependencies. This npm project serves only the public test vectors and adds no production dependency to the CLI or Go code. All mnemonics, passphrases and private keys are public test data. Never use them for funds.

## Sources and reproducibility

- The [pinned ethers tag](https://github.com/ethers-io/ethers.js/tree/v6.17.0), [Transaction API](https://docs.ethers.org/v6/api/transaction/) and [HD Wallet API](https://docs.ethers.org/v6/api/wallet/) document the reference. The installed, pinned version determines actual API behavior.
- The official npm tarball is `https://registry.npmjs.org/ethers/-/ethers-6.17.0.tgz`. Its SHA-512 integrity value is `sha512-BpyrpIPJ3ydEVow8zGaz1DuPS7YU8DcWxuBnY9a0UA/lvAPwrMr+EPXsfrul628SRaekPNeIM4UFh/91GWZang==`, checked against the tag and package metadata.
- reference/package-lock.json pins ethers and eight transitive packages. Running `npm ci --ignore-scripts` in a temporary directory verified tarball integrity. The installation and audit reported zero known advisories at the time. [THIRD_PARTY_NOTICES](reference/THIRD_PARTY_NOTICES.txt) preserves the original licenses, 0BSD for tslib and MIT for the other eight packages. The repository contains neither copies of the third-party JavaScript implementations nor node_modules.
- manifest.json pins the SHA-256 digests of the inputs and expected results, npm manifest and lockfile, and both read-only verification scripts. Verification leaves the expected results and earlier Plan, signature and transaction vectors unchanged.

reference_verify.mjs uses an HDNodeWallet without a connected provider to derive compressed public keys and addresses. It generates ERC20 transfer calls from a fixed ABI and preserves arbitrary size-limited Data for trusted calls. ethers calculates the nine-field unsignedSerialized preimage, signing digest, R, S, yParity, raw signed transaction, sender and TxHash. The script decodes the transaction again to check the result. Verification runs offline without RPC or broadcast.

reference_verify.py independently recomputes the same ethers results using the existing Python implementations of PBKDF2, BIP-32, point arithmetic, RFC6979, public key recovery, RLP and Keccak. For these vectors, the default CI command `make vectors-check` needs only Go and Python. It neither downloads nor runs npm. Go exercises all 12 cases from common Profile and capability checks through explicit typed intent, semantic Plan and CBOR, digest, public signature adaptation, assembly and output. It compares results byte for byte.

## Coverage and limits

The 12 cases include three comparisons with the wallet runtime, multiple chain IDs including values beyond uint64, maximum uint256 chain ID, Value and token amount, zero values, empty, short, arbitrary-method and 64 KiB Data, RLP integer boundaries, custom HD paths and a nonempty BIP-39 passphrase. The ethers nonce API uses JavaScript Number, so the maximum nonce in this corpus is 2^53-1. Go and the earlier Python vectors continue to cover 2^64-2 independently of ethers.

The ethers unsignedSerialized value is the nine-field signing preimage. The [SDK unsigned storage encoding](../eip1559-unsigned-v1/README.md) also carries zero-valued V, R and S fields. The comparison checks the digest and complete signed encoding while keeping the two unsigned byte layouts distinct.

The first three cases, runtime-native, runtime-erc20 and runtime-trusted, use the public parameters from the [encrypted wallet signing test](../../../../../application/keyruntime/evm_signature_test.go) to compare Go signatures, output bytes and TxHash with ethers. That test uses stand-ins for activation, approval and the Gate. Its scope excludes the production transaction API and authorization ledger. The remaining adapter cases use public Source test inputs and leave database registration and authorization to separate tests.

The testnet release review retained ethers 6.17.0 for the independent tool and pinned ws to 8.23.0 at the npm project root. The source digests for both npm files were updated. All twelve transaction vectors retain their original bytes.

## Verification

```sh
# Run from the repository root. The default check runs offline.
make vectors-check

# Optional. Install the pinned independent tool in a temporary directory, then verify offline.
mkdir -p /tmp/walletd-evm-reference
cp walletd/internal/adapters/chain/evm/testdata/interop-v1/reference/package.json /tmp/walletd-evm-reference/
cp walletd/internal/adapters/chain/evm/testdata/interop-v1/reference/package-lock.json /tmp/walletd-evm-reference/
npm ci --prefix /tmp/walletd-evm-reference --ignore-scripts --no-fund
make evm-reference-check EVM_REFERENCE_RUNTIME=/tmp/walletd-evm-reference
```

[Interoperability tests](../../interop_test.go) verify fixed results offline. They do not execute on-chain transactions, estimate live gas usage or verify contract business outcomes. See the [RPC tests](../../rpc_test.go) and [receipt verification tests](../../chain_evidence_test.go) for read-only RPC and on-chain evidence.
