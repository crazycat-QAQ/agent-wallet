// Package reconciliation keeps canonical-chain observations separate from the
// signing workflow. Only signed verified finality can consume a nonce or risk.
package reconciliation

import (
	"crypto/sha256"
	"encoding/json"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	journal "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/journal"
	quota "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	"time"
)

const FinalityDomain = "agent-wallet/nonce-group-finality/v1"
const ObservationDomain = "agent-wallet/chain-observation/v1"

type Disposition string

const Executed Disposition = "EXECUTED"
const Superseded Disposition = "SUPERSEDED"
const UnsignedSuperseded Disposition = "UNSIGNED_SUPERSEDED"
const AlreadySettled Disposition = "ALREADY_SETTLED"
const AlreadyReleased Disposition = "ALREADY_RELEASED"

type Resolution struct {
	Ref             job.JobRef
	EntryHash       [32]byte
	Previous        quota.State
	PreviousVersion core.StateVersion
	Disposition     Disposition
}
type Finality struct {
	Slot        quota.Slot
	Anchor      evm.NonceLeaseRef
	SlotVersion core.StateVersion
	QueryRef    job.JobRef
	QueryPlan   evm.TransactionPlan
	Winner      *job.JobRef // nil is external/unaccounted: keep risk and quarantine.
	EVM         quota.EVMFinalized
	Resolutions []Resolution
	QuotaHead   quota.Head
	AcceptedAt  time.Time
}

func (f Finality) Validate() error {
	if !f.EVM.ValidFees() || f.EVM.FeeContract != f.QueryPlan.Parameters().FeeContract || f.Slot.Validate() != nil || f.Anchor.Validate() != nil || f.Anchor.Wallet != f.QueryRef.Wallet || f.QueryRef.Validate() != nil || f.QueryRef.Environment != f.Slot.Account.Environment || f.Anchor.Wallet.InstanceID != f.Slot.Account.InstanceID || f.SlotVersion == 0 || uint64(f.SlotVersion) >= core.MaxVersion || f.QueryPlan.ValidateStructure() != nil || f.QueryPlan.Header().Binding.Wallet != f.Anchor.Wallet || f.QueryPlan.Parameters().From != f.Slot.Account.Address || f.QueryPlan.Header().Binding.Selection.Chain != f.Slot.Account.Chain || f.EVM.TransactionHash == [32]byte{} || f.EVM.ReceiptBlock.Hash == [32]byte{} || f.EVM.FinalityAnchor.Hash == [32]byte{} || f.EVM.FinalityAnchor.Number < f.EVM.ReceiptBlock.Number || f.EVM.ActualGas.Validate() != nil || f.EVM.OuterValueSpent.Validate() != nil || f.QuotaHead.Validate() != nil || f.QuotaHead.Scope != quota.ScopeOf(f.QueryRef) || !core.ValidTime(f.AcceptedAt) || len(f.Resolutions) > 17 {
		return core.ErrInvalidArgument
	}
	n, _ := f.QueryPlan.Parameters().Nonce.Uint64()
	if n != f.Slot.Nonce {
		return core.ErrInvalidArgument
	}
	if f.Winner == nil {
		if len(f.Resolutions) != 0 {
			return core.ErrInvalidArgument
		}
	} else {
		if f.Winner.Validate() != nil || f.Winner.Wallet != f.Anchor.Wallet || f.Winner.Environment != f.Slot.Account.Environment || len(f.Resolutions) == 0 {
			return core.ErrInvalidArgument
		}
	}
	seen := map[job.JobRef]bool{}
	for _, r := range f.Resolutions {
		if r.Ref.Validate() != nil || r.Ref.Wallet != f.Anchor.Wallet || r.EntryHash == [32]byte{} || seen[r.Ref] || r.PreviousVersion < 1 || r.PreviousVersion > 3 {
			return core.ErrInvalidArgument
		}
		seen[r.Ref] = true
		switch r.Disposition {
		case Executed, Superseded:
			if r.Previous != quota.Exposed {
				return core.ErrInvalidArgument
			}
		case UnsignedSuperseded:
			if r.Previous != quota.Reserved {
				return core.ErrInvalidArgument
			}
		case AlreadySettled:
			if r.Previous != quota.Settled {
				return core.ErrInvalidArgument
			}
		case AlreadyReleased:
			if r.Previous != quota.Released {
				return core.ErrInvalidArgument
			}
		default:
			return core.ErrInvalidArgument
		}
	}
	return nil
}

type FinalizedRecord struct {
	Body   Finality
	Hash   [32]byte
	Device journal.SignedRecord
}

func (r FinalizedRecord) Validate() error {
	if r.Body.Validate() != nil || r.Hash == [32]byte{} || r.Device.Validate() != nil || r.Device.Record.Fact.StateHash != r.Hash || r.Device.Record.Chain.Wallet != r.Body.Anchor.Wallet || r.Device.Record.Fact.SubjectID != r.Body.Anchor.RequestID || r.Device.Record.Fact.Version != r.Body.SlotVersion+1 {
		return core.ErrInvalidArgument
	}
	return nil
}
func EntryHash(e quota.Entry) ([32]byte, error) {
	if e.Validate() != nil {
		return [32]byte{}, core.ErrInvalidArgument
	}
	b, err := json.Marshal(e)
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(append([]byte("agent-wallet/quota-entry-snapshot/v1\x00"), b...)), nil
}

type Observation struct {
	FeeConflict                        evm.HistoricalFeeConflict `json:",omitzero"`
	Slot                               quota.Slot
	Anchor                             evm.NonceLeaseRef
	State                              evm.EvidenceState
	Reason                             evm.EvidenceReason
	Head, FinalityAnchor, ReceiptBlock evm.BlockReference
	TransactionHash                    [32]byte
	ObservedAt                         time.Time
}

func (o Observation) Validate() error {
	if o.Slot.Validate() != nil || o.Anchor.Validate() != nil || o.Anchor.Wallet.InstanceID != o.Slot.Account.InstanceID || !core.ValidTime(o.ObservedAt) {
		return core.ErrInvalidArgument
	}
	if o.Reason == evm.ReasonLegacyFeeExceeded {
		if !o.FeeConflict.Valid() || o.State != evm.EvidenceUnknown || o.TransactionHash == ([32]byte{}) || o.ReceiptBlock.Hash == ([32]byte{}) || o.FinalityAnchor.Hash == ([32]byte{}) || o.FinalityAnchor.Number < o.ReceiptBlock.Number {
			return core.ErrInvalidArgument
		}
	} else if o.FeeConflict != (evm.HistoricalFeeConflict{}) {
		return core.ErrInvalidArgument
	}
	switch o.State {
	case evm.EvidenceUnknown, evm.EvidencePending, evm.EvidenceConfirming, evm.EvidenceFinalizedSuccess, evm.EvidenceFinalizedRevert:
	default:
		return core.ErrInvalidArgument
	}
	return nil
}

type Blocker struct {
	Slot          evm.NonceSlot
	Phase         string
	Reason        string
	Action        string
	AppendBlocked bool
	Latest        *Observation
	Finalized     *FinalizedRecord
}
type Outcome struct {
	Observation *Observation
	Finalized   *FinalizedRecord
	Blocker     Blocker
}
