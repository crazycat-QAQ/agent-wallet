# Mainnet fee verification samples

Each compressed JSON file captures one ordinary Type 2 transfer, the complete block containing it, its receipt, the latest and finalized blocks at the time of capture, and the sender’s native currency balances at the preceding block and the inclusion block. The source field identifies a public RPC endpoint. The calls field indexes recorded responses by method and normalized parameters. Offline tests fail if they request an unrecorded response. Block headers read back by number use the same recorded block data. Verification covers both the confirmation anchor and the sender.

| Network | Inclusion block | Fee in base units | Original transaction |
|---|---:|---:|---|
| Ethereum | 26426588 | 4053129864000 | [0xc46f0be88e7a895797aa1666212c730143cfdea6694a6401e5c77be12b5c26d1](https://etherscan.io/tx/0xc46f0be88e7a895797aa1666212c730143cfdea6694a6401e5c77be12b5c26d1) |
| BSC | 133902683 | 1050961233000 | [0x120b5f5e482bbdfe27defa4c15a57f0200561184afa9bb7406be7c38406f21ca](https://bscscan.com/tx/0x120b5f5e482bbdfe27defa4c15a57f0200561184afa9bb7406be7c38406f21ca) |
| Base | 58148200 | 128240938716 | [0xa1d58bd5d3f7076ece849194df73860111c88acc9f601f325f78965bc0a439fe](https://basescan.org/tx/0xa1d58bd5d3f7076ece849194df73860111c88acc9f601f325f78965bc0a439fe) |
| Arbitrum One | 524703605 | 426861909309 | [0x4faab0c6015ef124cc7bb62e05d0f8cce504887a07456c1f5b920553d2bf387d](https://arbiscan.io/tx/0x4faab0c6015ef124cc7bb62e05d0f8cce504887a07456c1f5b920553d2bf387d) |

The independent expected fee equals the sender’s balance at the previous block minus its balance at the inclusion block minus the transferred principal. Each sample was selected after checking that the sender made only this one top-level transfer in the block. The balance difference after subtracting the principal was compared with the independently summed fee components. For Base, the operator field stores the GasPriceOracle result for the actual gasUsed and canonical inclusion block hash. For Arbitrum, total gas already includes the parent-chain posting fee. The complete blocks for both L2 networks retain system transactions.

To reproduce the measurements, call eth_getTransactionByHash and eth_getTransactionReceipt on each network using the hash in the table. Call eth_getBalance at the inclusion block and the preceding block. The RPC endpoint must support historical state at those heights. All four samples use public historical transactions. W1 authorization and signing use a separate local test wallet.
