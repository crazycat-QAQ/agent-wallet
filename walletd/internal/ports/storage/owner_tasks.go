package storage

import (
	"context"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	p "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
)

type TaskEvent struct {
	Cursor uint64      `json:"cursor"`
	Phase  p.TaskPhase `json:"phase"`
}
type OwnerTaskStore interface {
	Register(context.Context, core.InstanceID, p.SignedTask) (p.TaskRecord, error)
	Get(context.Context, core.InstanceID, core.OperationID) (p.TaskRecord, error)
	RecentForPair(context.Context, core.InstanceID, string) (p.TaskRecord, error)
	Pair(context.Context, core.InstanceID, string) (p.TaskRecord, error)
	Advance(context.Context, core.InstanceID, core.OperationID, p.TaskPhase) error
	Renew(context.Context, core.InstanceID, peering.RenewalRequest, identity.MessageTime) error
	CreationEvent(context.Context, core.InstanceID, core.OperationID, string) error
	OpeningNomination(context.Context, string) (string, error)
	AssignSession(context.Context, core.InstanceID, core.OperationID, string) error
	Events(context.Context, core.InstanceID, core.OperationID, uint64) ([]TaskEvent, error)
	Pending(context.Context, core.InstanceID, string, int, bool, bool) ([]core.OperationID, error)
}
