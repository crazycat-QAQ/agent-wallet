package storage

import (
	"context"
	audit "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/audit"
)

// Append joins this UOW; returned Head is provisional until outer COMMIT.
// Scope/keys/signatures and exact event bytes are checked by the adapter.
type AuditRepository interface {
	Head(context.Context, audit.Chain) (audit.Head, error)
	Get(context.Context, audit.Chain, string) (audit.SignedEvent, error)
	ListAfter(context.Context, audit.Chain, uint64, int) ([]audit.SignedEvent, error)
	Append(context.Context, audit.Head, audit.SignedEvent) (audit.Head, error)
}
