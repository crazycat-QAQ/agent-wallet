package storage

import (
	"context"
	audit "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/audit"
	journal "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/journal"
)

// Only this transaction may append; Head/result is provisional until COMMIT.
type CriticalJournal interface {
	Head(context.Context, audit.Chain) (journal.Head, error)
	Get(context.Context, audit.Chain, string) (journal.SignedRecord, error)
	ListAfter(context.Context, audit.Chain, uint64, int) ([]journal.SignedRecord, error)
	Append(context.Context, journal.Head, journal.SignedRecord) (journal.Head, error)
}
