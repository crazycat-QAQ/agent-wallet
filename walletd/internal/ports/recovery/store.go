// Package recovery defines ciphertext-only storage outside SQLite transactions.
package recovery

import (
	"context"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/recovery"
)

// Put is immutable and idempotent. Get must reject aliases and corruption.
// No Delete: removing history belongs to a separate authorized destruction flow.
type RecoveryStore interface {
	Put(context.Context, model.Envelope) error
	Get(context.Context, string) (model.Envelope, error)
}

// Destinations is selected by the fixed composition. Publish invokes verify
// on bytes fetched from each required location before returning any evidence.
type Destinations interface {
	Publish(context.Context, string, string, model.Envelope, func(model.Envelope) error) (model.Placement, error)
	Read(context.Context, model.Metadata) (model.Envelope, error)
	Fetch(context.Context, string, model.Permit) (model.Envelope, error)
}

func Publish(ctx context.Context, store RecoveryStore, profile, task string, p model.Envelope, verify func(model.Envelope) error) (model.Placement, error) {
	if routed, ok := store.(Destinations); ok {
		return routed.Publish(ctx, profile, task, p, verify)
	}
	var zero model.Placement
	if profile != "" || store == nil {
		return zero, core.ErrStorageConfiguration
	}
	if e := store.Put(ctx, p); e != nil {
		return zero, e
	}
	disk, e := store.Get(ctx, p.ID())
	if e != nil {
		return zero, e
	}
	return zero, verify(disk)
}
func Read(ctx context.Context, s RecoveryStore, m model.Metadata) (model.Envelope, error) {
	if r, ok := s.(Destinations); ok {
		return r.Read(ctx, m)
	}
	if m.Placement != (model.Placement{}) {
		return model.Envelope{}, core.ErrStorageConfiguration
	}
	return s.Get(ctx, m.ID)
}

// Locations returns independent observations so one unavailable destination
// cannot hide the state of the other required copy.
type Locations interface {
	InspectLocations(context.Context, model.Metadata) map[string]error
}
