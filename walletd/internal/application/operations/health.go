// Package operations reports current operational conditions without granting signing authority.
package operations

import (
	"context"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

type Health struct {
	Store    storage.UnitOfWork
	Instance core.InstanceID
	Role     core.NodeRole
	Identity func(context.Context) (bool, error)
}

func (h Health) Storage(ctx context.Context) bool {
	if db, ok := h.Store.(storage.DatabaseHealth); ok {
		if db.Health(ctx) != nil {
			return false
		}
	}
	return h.Store.WithinTransaction(storage.PeerAdmission(ctx), func(tx storage.TxPorts) error {
		i, e := tx.Instances().Get(tx.Context(), h.Instance)
		if e != nil {
			return e
		}
		if i.NodeRole != h.Role || i.State != core.InstanceInitialized {
			return core.ErrInvalidTransition
		}
		return tx.AuthorityStateRecoveryGuard().CheckSigning(tx.Context(), h.Role)
	}) == nil
}
func (h Health) Ready(ctx context.Context) bool {
	if !h.Storage(ctx) {
		return false
	}
	ok, e := h.Identity(ctx)
	return e == nil && ok
}
