package evm

import (
	domainchain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	domainevm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
)

// PlanCodec commits structurally valid plans; it is not an ABI verifier,
// Intent equivalence check, authorization decision, chain signer or TxHash.
// Decode is strict, bounded and returns no partial result on error. Output is
// caller-owned. Implementations are safe for concurrent use. No generic/hash-
// raw-bytes or caller-supplied domain/version/encoding options are exposed.
type PlanCodec interface {
	EncodePlan(domainevm.TransactionPlan) ([]byte, error)
	DecodePlan([]byte) (domainevm.TransactionPlan, error)
	HashPlan(domainevm.TransactionPlan) (domainchain.PlanHash, error)
}
