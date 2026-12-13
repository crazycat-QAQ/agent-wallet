package evm

import (
	chain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	"time"
)

const BroadcastReportDomain = "agent-wallet/broadcast-report/v1"
const BroadcastReportBodyType identity.BodyType = "transaction.report-broadcast.v1"

type BroadcastOutcome string

const BroadcastSubmitted BroadcastOutcome = "SUBMITTED"
const BroadcastFailed BroadcastOutcome = "FAILED"
const BroadcastTimedOut BroadcastOutcome = "TIMED_OUT"

type BroadcastFailure string

const BroadcastNoFailure BroadcastFailure = "NONE"
const BroadcastTransportFailure BroadcastFailure = "TRANSPORT_FAILURE"
const BroadcastRejected BroadcastFailure = "DESTINATION_REJECTED"
const BroadcastUnknown BroadcastFailure = "UNKNOWN"

type BroadcastReport struct {
	Ref              job.JobRef
	ReportID         string
	PlanHash         chain.PlanHash
	Generation       core.StateVersion
	SigningAttemptID string
	Outcome          BroadcastOutcome
	TransactionHash  *TransactionHash // Untrusted hint, never execution/finality evidence.
	Failure          BroadcastFailure
}

func (b BroadcastReport) Clone() BroadcastReport {
	if b.TransactionHash != nil {
		x := *b.TransactionHash
		b.TransactionHash = &x
	}
	return b
}
func (b BroadcastReport) Validate() error {
	if b.Ref.Validate() != nil || !core.ValidToken(b.ReportID, core.MaxIdentifierBytes) || b.PlanHash == (chain.PlanHash{}) || b.Generation == 0 || uint64(b.Generation) > core.MaxVersion || !core.ValidToken(b.SigningAttemptID, core.MaxIdentifierBytes) || b.TransactionHash != nil && b.TransactionHash.Validate() != nil {
		return core.ErrInvalidArgument
	}
	switch b.Outcome {
	case BroadcastSubmitted:
		if b.TransactionHash == nil || b.Failure != BroadcastNoFailure {
			return core.ErrInvalidArgument
		}
	case BroadcastFailed:
		if b.Failure != BroadcastTransportFailure && b.Failure != BroadcastRejected && b.Failure != BroadcastUnknown {
			return core.ErrInvalidArgument
		}
	case BroadcastTimedOut:
		if b.Failure != BroadcastUnknown && b.Failure != BroadcastTransportFailure {
			return core.ErrInvalidArgument
		}
	default:
		return core.ErrInvalidArgument
	}
	return nil
}

type BroadcastRequest struct {
	Body  BroadcastReport
	Proof identity.SignedAgentRequest
}

func (q BroadcastRequest) Validate() error {
	if q.Body.Validate() != nil || q.Proof.Validate() != nil {
		return core.ErrInvalidArgument
	}
	return nil
}

type BroadcastReceipt struct {
	Ref       job.JobRef
	ReportID  string
	Sequence  uint64
	BodyHash  [32]byte
	ProofHash [32]byte
	Operation core.OperationRef
	CreatedAt time.Time
}

func (r BroadcastReceipt) Validate() error {
	if r.Ref.Validate() != nil || !core.ValidToken(r.ReportID, core.MaxIdentifierBytes) || r.Sequence == 0 || r.Sequence > core.MaxVersion || r.BodyHash == [32]byte{} || r.ProofHash == [32]byte{} || r.Operation.Validate() != nil || r.Operation.Scope != (core.OperationScope{InstanceID: r.Ref.Wallet.InstanceID, WalletID: r.Ref.Wallet.WalletID}) || !core.ValidTime(r.CreatedAt) {
		return core.ErrInvalidArgument
	}
	return nil
}

type BroadcastObservation struct {
	Request BroadcastRequest
	Receipt BroadcastReceipt
}

func (o BroadcastObservation) Validate() error {
	if o.Request.Validate() != nil || o.Receipt.Validate() != nil || o.Request.Body.Ref != o.Receipt.Ref || o.Request.Body.ReportID != o.Receipt.ReportID {
		return core.ErrInvalidArgument
	}
	return nil
}
