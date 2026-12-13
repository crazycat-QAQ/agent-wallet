package transaction

import (
	chain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"time"
)

// PreparedEvent is a durable local workflow fact, not Signed Audit or Outbox.
// The later audit/outbox use cases can project it without recreating the Plan.
type PreparedEvent struct {
	ID         string
	Ref        JobRef
	Sequence   uint64
	Kind       string
	PlanHash   chain.PlanHash
	JobVersion core.StateVersion
	CreatedAt  time.Time
}

func (e PreparedEvent) Validate() error {
	if !core.ValidToken(e.ID, core.MaxIdentifierBytes) || e.Ref.Validate() != nil || e.Sequence != 1 || e.Kind != "PREPARED" || e.PlanHash == (chain.PlanHash{}) || e.JobVersion != 2 || !core.ValidTime(e.CreatedAt) {
		return core.ErrInvalidArgument
	}
	return nil
}
