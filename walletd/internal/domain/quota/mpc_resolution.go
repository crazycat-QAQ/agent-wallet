package quota

import (
	"crypto/sha256"
	"encoding/json"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	"time"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/audit"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
)

// A release fences the original authorization. A settlement identifies the
// finalized transaction that actually consumed the physical nonce.
type MPCResolution struct {
	Adjustment   *FeeAdjustment  `json:",omitempty"`
	FeeContract  evm.FeeContract `json:",omitempty"`
	Winner       string          `json:",omitempty"`
	Ref          job.JobRef
	SessionID    string
	PlanHash     [32]byte
	ExposureHash Hash
	Final        *EVMFinalized
	Cancel       bool
	Sequence     core.StateVersion
	At           time.Time
}

func (r MPCResolution) Event() (string, audit.Kind) {
	if r.Final == nil {
		return "mpc-release", audit.ReservationReleased
	}
	return "mpc-settle", audit.Settled
}

func (r MPCResolution) Hash() ([32]byte, error) {
	expected := r.Winner == "" && r.Final != nil && r.FeeContract == evm.AdditiveEstimateV1
	if (r.Adjustment != nil) != expected || expected && !r.Adjustment.valid(r.Final.ActualGas) {
		return [32]byte{}, core.ErrInvalidArgument
	}
	if r.FeeContract.Rule() == "" {
		return [32]byte{}, core.ErrInvalidArgument
	}
	if v := r.Final; v != nil && (!v.ValidFees() || r.Winner == "" && v.FeeContract != r.FeeContract) {
		return [32]byte{}, core.ErrScopeMismatch
	}
	if r.Winner != "" && (!core.ValidToken(r.Winner, core.MaxIdentifierBytes) || r.Winner == r.Ref.RequestID || r.Final == nil || r.Cancel) || r.Ref.Validate() != nil || !mpcsession.ValidSessionID(r.SessionID) || r.PlanHash == [32]byte{} || r.Sequence == 0 || !core.ValidTime(r.At) || (r.Final == nil) != (r.ExposureHash == Hash{}) || r.Cancel && r.Final == nil {
		return [32]byte{}, core.ErrInvalidArgument
	}
	if v := r.Final; v != nil && (v.TransactionHash == [32]byte{} || v.ReceiptBlock.Hash == [32]byte{} || v.FinalityAnchor.Hash == [32]byte{} || v.FinalityAnchor.Number < v.ReceiptBlock.Number || v.ActualGas.Validate() != nil || v.OuterValueSpent.Validate() != nil || r.Cancel && (!v.OuterValueSpent.IsZero() || v.TokenTransferProven)) {
		return [32]byte{}, core.ErrInvalidArgument
	}
	b, e := json.Marshal(r)
	return sha256.Sum256(append([]byte("agent-wallet/mpc-quota-resolution/v1\x00"), b...)), e
}
