package quota

import (
	chain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	"time"
)

const ExposureDomain = "agent-wallet/exposure-receipt/v1"
const SignedExposureDomain = "agent-wallet/signed-exposure-receipt/v1"
const SettlementDomain = "agent-wallet/finalized-settlement/v1"

// Protocol-neutral binding. A LocalHD operation must not invent MPC fields.
// MPC has no active implementation here; a protocol adapter must supply its
// verified checkpoint when its production signing chapter is implemented.
type MPCCheckpoint struct {
	SessionID, ActiveConfigID string
	Hash                      [32]byte
}
type LockExposureRequest struct {
	Ref               job.JobRef
	ReservationID     string
	AuthorizationHash Hash
	PlanHash          chain.PlanHash
	SigningAttemptID  string
	Mode              core.WalletMode
	MPC               *MPCCheckpoint
}

func (q LockExposureRequest) Validate() error {
	if q.Ref.Validate() != nil || !core.ValidToken(q.ReservationID, core.MaxIdentifierBytes) || q.AuthorizationHash == (Hash{}) || q.PlanHash == (chain.PlanHash{}) || !core.ValidToken(q.SigningAttemptID, core.MaxIdentifierBytes) {
		return core.ErrInvalidArgument
	}
	switch q.Mode {
	case core.WalletLocalHD:
		if q.MPC != nil {
			return core.ErrInvalidArgument
		}
	case core.WalletMPC2of2:
		if q.MPC == nil || !core.ValidToken(q.MPC.SessionID, core.MaxIdentifierBytes) || !core.ValidToken(q.MPC.ActiveConfigID, core.MaxIdentifierBytes) || q.MPC.Hash == [32]byte{} {
			return core.ErrInvalidArgument
		}
	default:
		return core.ErrInvalidArgument
	}
	return nil
}
func (q LockExposureRequest) Clone() LockExposureRequest {
	if q.MPC != nil {
		v := *q.MPC
		q.MPC = &v
	}
	return q
}
func SameRequest(a, b LockExposureRequest) bool {
	if (a.MPC == nil) != (b.MPC == nil) {
		return false
	}
	if a.MPC != nil && *a.MPC != *b.MPC {
		return false
	}
	a.MPC = nil
	b.MPC = nil
	return a == b
}

type ExposureReceipt struct {
	Version     uint64
	Request     LockExposureRequest
	Reservation Entry // Original signed usage; no recalculated/double-debited amount.
	Sequence    core.StateVersion
	JobVersion  core.StateVersion
	Authority   Authority
	LockedAt    time.Time
}

func (r ExposureReceipt) Validate() error {
	q := r.Request
	e := r.Reservation
	if r.Version != 1 || q.Validate() != nil || e.Validate() != nil || (e.Source != "" && !(e.Source == SourceRecoveryCancel && q.Mode == core.WalletMPC2of2 && q.MPC != nil && r.Authority.Actor == core.RolePolicy)) || e.State != Reserved || q.Ref != e.Ref || q.ReservationID != e.ID || q.PlanHash != e.Plan.Hash || r.Sequence == 0 || uint64(r.Sequence) > core.MaxVersion || r.JobVersion != 4 || r.Authority.Validate() != nil || r.Authority.InstanceID != e.Ref.Wallet.InstanceID || r.Authority.Environment != e.Ref.Environment || !core.ValidTime(r.LockedAt) || r.LockedAt.Before(e.CreatedAt) || !r.LockedAt.Before(e.ValidUntil) {
		return core.ErrInvalidArgument
	}
	return nil
}

type SignedExposure struct {
	Receipt   ExposureReceipt
	Signature identity.MessageSignature
}

func (r SignedExposure) Validate() error {
	if r.Receipt.Validate() != nil || r.Signature == (identity.MessageSignature{}) {
		return core.ErrInvalidArgument
	}
	return nil
}

// Durable evidence, not a fresh execution permission. Queries never create a
// second SignatureGateCommit. Only a known successful initial COMMIT can do so.
type GateRecord struct {
	Exposure     SignedExposure
	ExposureHash Hash
	JournalHash  [32]byte
	Version      core.StateVersion
}

func (r GateRecord) Validate() error {
	if r.Exposure.Validate() != nil || r.ExposureHash == (Hash{}) || r.JournalHash == [32]byte{} || r.Version != 1 {
		return core.ErrInvalidArgument
	}
	return nil
}

// Trusted verifier output is consumed by an internal settlement use case, never
// accepted as an HTTP/CLI "finalized" flag. The EVM branch is explicit.
type EVMFinalized struct {
	Fees                evm.PaidFees    `json:",omitzero"`
	FeeContract         evm.FeeContract `json:",omitempty"`
	TransactionHash     [32]byte
	ReceiptBlock        evm.BlockReference
	FinalityAnchor      evm.BlockReference
	Success             bool
	ActualGas           evm.Uint256
	OuterValueSpent     evm.Uint256
	TokenTransferProven bool
}

func (v EVMFinalized) ValidFees() bool {
	if v.FeeContract == evm.AdditiveEstimateV1 || v.FeeContract == "" && v.Fees != (evm.PaidFees{}) {
		total, err := v.Fees.Total()
		return err == nil && total == v.ActualGas
	}
	return v.Fees == (evm.PaidFees{}) && v.FeeContract != evm.AdditiveCapV1 && v.FeeContract.Rule() != "" && v.ActualGas.Validate() == nil
}

type SettlementRecord struct {
	Version      uint64
	Ref          job.JobRef
	PlanHash     chain.PlanHash
	ExposureHash Hash
	EVM          EVMFinalized
	Sequence     core.StateVersion
	AcceptedAt   time.Time // First verified finality acceptance, conservatively charged here.
}

func (r SettlementRecord) Validate() error {
	v := r.EVM
	// The prior wire schema committed the mode before fee components were installed.
	// Keep old commitments decodable. New allocations require complete evidence.
	if v.FeeContract.Rule() == "" || v.ActualGas.Validate() != nil || (v.Fees != (evm.PaidFees{}) && !v.ValidFees()) || r.Version != 1 || r.Ref.Validate() != nil || r.PlanHash == (chain.PlanHash{}) || r.ExposureHash == (Hash{}) || r.Sequence == 0 || uint64(r.Sequence) > core.MaxVersion || !core.ValidTime(r.AcceptedAt) || v.TransactionHash == [32]byte{} || v.ReceiptBlock.Hash == [32]byte{} || v.FinalityAnchor.Hash == [32]byte{} || v.FinalityAnchor.Number < v.ReceiptBlock.Number || v.ActualGas.Validate() != nil || v.OuterValueSpent.Validate() != nil || !v.Success && !v.OuterValueSpent.IsZero() {
		return core.ErrInvalidArgument
	}
	return nil
}
