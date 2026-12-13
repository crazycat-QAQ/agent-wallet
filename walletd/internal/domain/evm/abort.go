package evm

import (
	chain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	"time"
)

const CancelBodyType identity.BodyType = "transaction.cancel.v1"
const OwnerAbortBodyType identity.BodyType = "transaction.abort.v1"
const DefaultPrepareLifetime = 15 * time.Minute

type AbortReason string

const (
	AbortCancel AbortReason = "CANCEL"
	AbortExpire AbortReason = "EXPIRE"
)

// Exact target commitment; envelope replay identity is independent of Job identity.
type AbortBody struct {
	Ref        model.JobRef
	PlanHash   chain.PlanHash
	Generation core.StateVersion
	JobVersion core.StateVersion
	Reason     AbortReason
}

func (b AbortBody) Validate() error {
	if b.Ref.Validate() != nil || b.PlanHash == (chain.PlanHash{}) || b.Generation == 0 || uint64(b.Generation) > core.MaxVersion || b.JobVersion < 2 || uint64(b.JobVersion) >= core.MaxVersion || b.Reason != AbortCancel && b.Reason != AbortExpire {
		return core.ErrInvalidArgument
	}
	return nil
}

// Proofs are public authenticated envelopes. Exactly one actor is required.
type AbortRequest struct {
	Body  AbortBody
	Agent *identity.SignedAgentRequest
	Owner *identity.SignedOwnerCommand
}

func (q AbortRequest) Validate() error {
	if q.Body.Validate() != nil || (q.Agent == nil) == (q.Owner == nil) {
		return core.ErrInvalidArgument
	}
	if q.Agent != nil {
		return q.Agent.Validate()
	}
	return q.Owner.Validate()
}
