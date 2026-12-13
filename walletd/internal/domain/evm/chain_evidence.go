package evm

import (
	chain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
)

type BlockTag string

const (
	BlockByNumber  BlockTag = "number"
	BlockLatest    BlockTag = "latest"
	BlockFinalized BlockTag = "finalized"
)

type BlockRequest struct {
	Tag    BlockTag
	Number uint64
}

func (r BlockRequest) Validate() error {
	if r.Tag == BlockByNumber || (r.Tag == BlockLatest || r.Tag == BlockFinalized) && r.Number == 0 {
		return nil
	}
	return core.ErrInvalidArgument
}

type BlockReference struct {
	Number uint64
	Hash   [32]byte
}
type BlockHeader struct {
	Reference     BlockReference
	ParentHash    [32]byte
	BaseFeePerGas Uint256
}

func (h BlockHeader) Validate() error {
	if h.Reference.Hash == ([32]byte{}) {
		return core.ErrInvalidArgument
	}
	return nil
}

type AccountState struct {
	At BlockReference
	// Observed account nonces may equal MaxUint64 (exhaustion), unlike a new plan.
	ConfirmedNonce uint64
	PendingNonce   uint64
	Balance        Uint256
}
type TransactionLocator struct {
	Hash   TransactionHash
	Sender Address
	Nonce  uint64
	Type   uint64
}
type ObservedBlock struct {
	Header       BlockHeader
	Transactions []TransactionLocator
}

// Full observations currently support Type-2 only. Scans recognize other types
// to avoid overlooking a consumed nonce, but never settle unsupported semantics.
type ObservedTransaction struct {
	Selection            chain.Selection
	Hash                 TransactionHash
	Sender               Address
	To                   Address
	Nonce                uint64
	GasLimit             uint64
	MaxFeePerGas         Uint256
	MaxPriorityFeePerGas Uint256
	Value                Uint256
	Data                 Calldata
	Pending              bool
}
type ReceiptLog struct {
	Address Address
	Topics  [][32]byte
	Data    []byte
}
type TransactionReceipt struct {
	L1DataFee, OperatorFee Uint256
	Hash                   TransactionHash
	Block                  BlockReference
	TransactionIndex       uint64
	Succeeded              bool
	GasUsed                uint64
	EffectiveGasPrice      Uint256
	Logs                   []ReceiptLog
}

// ObservationStart is a persisted job fact, not a caller-selected search window.
// ExpectedHash is optional; it is only a hint until transaction/receipt checks.
type EvidenceQuery struct {
	Plan             TransactionPlan
	ExpectedHash     TransactionHash
	ObservationStart uint64
}

func (q EvidenceQuery) Validate() error { return q.Plan.ValidateStructure() }

type EvidenceState string

const (
	EvidenceUnknown          EvidenceState = "UNKNOWN"
	EvidencePending          EvidenceState = "PENDING"
	EvidenceConfirming       EvidenceState = "CONFIRMING"
	EvidenceFinalizedSuccess EvidenceState = "FINALIZED_SUCCESS"
	EvidenceFinalizedRevert  EvidenceState = "FINALIZED_REVERT"
)

type EvidenceReason string

const (
	ReasonNotObserved       EvidenceReason = "NOT_OBSERVED"
	ReasonIncompleteRange   EvidenceReason = "INCOMPLETE_RANGE"
	ReasonMissingReceipt    EvidenceReason = "MISSING_RECEIPT"
	ReasonInconsistent      EvidenceReason = "INCONSISTENT_OR_REORG"
	ReasonUnavailable       EvidenceReason = "RPC_UNAVAILABLE"
	ReasonUnsupported       EvidenceReason = "UNSUPPORTED_TRANSACTION"
	ReasonLegacyFeeExceeded EvidenceReason = "LEGACY_FEE_CAP_EXCEEDED"
	ReasonTokenUnproven     EvidenceReason = "TOKEN_TRANSFER_UNPROVEN"
)

type TransactionRelation string

const (
	RelationOriginal    TransactionRelation = "original"
	RelationCancel      TransactionRelation = "cancel"
	RelationReplacement TransactionRelation = "replacement"
)

// ChainEvidence contains public observations, NOT an authorization or permission
// to release exposure. Only finalized states have final execution evidence.
// TokenTransferProven applies solely to the original ERC20 transfer. Custom calls
// always report outer execution/value/gas and never token/allowance business facts.
// RPCClient owns returned slices; each result is detached from all other calls.
type ChainEvidence struct {
	FeeConflict         HistoricalFeeConflict `json:",omitzero"`
	Query               EvidenceQuery
	State               EvidenceState
	Reason              EvidenceReason
	Relation            TransactionRelation
	ObservedHead        BlockReference
	FinalityAnchor      BlockReference
	Transaction         ObservedTransaction
	Receipt             TransactionReceipt
	Confirmations       uint64
	OuterValueSpent     Uint256
	GasCost             Uint256
	TokenTransferProven bool
}

// A finalized charge outside the original authorization. This public evidence
// cannot release an exposure or authorize signing under a different contract.
type HistoricalFeeConflict struct {
	Ceiling Uint256
	Fees    PaidFees
}

func (v HistoricalFeeConflict) Valid() bool {
	total, err := v.Fees.Total()
	return err == nil && v.Ceiling.Validate() == nil && amountGreater(total, v.Ceiling)
}
