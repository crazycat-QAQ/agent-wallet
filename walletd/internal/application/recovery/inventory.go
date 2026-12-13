// Package recovery coordinates durable package files with their transaction-bound index.
package recovery

import (
	"context"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/recovery"
	port "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/recovery"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"time"
)

type Inventory struct {
	Files port.RecoveryStore
	DB    storage.UnitOfWork
}

func (i Inventory) Publish(ctx context.Context, p model.Envelope, at time.Time, check func(storage.TxPorts) error) error {
	if i.Files == nil || i.DB == nil || check == nil {
		return core.ErrStorageUnavailable
	}
	if e := i.Files.Put(ctx, p); e != nil {
		return e
	}
	return i.DB.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		if e := check(tx); e != nil {
			return e
		}
		return tx.Recovery().PutPackage(tx.Context(), model.Metadata{ID: p.ID(), Location: p.ID(), Identity: p.Identity, CreatedAt: at.UTC()})
	})
}
func (i Inventory) Read(ctx context.Context, expected model.Identity, id string) (model.Envelope, error) {
	var empty model.Envelope
	if i.Files == nil || i.DB == nil {
		return empty, core.ErrStorageUnavailable
	}
	var meta model.Metadata
	e := i.DB.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		v, e := tx.Recovery().Package(tx.Context(), expected.Wallet(), id)
		if e != nil {
			return e
		}
		meta = v
		if v.Identity != expected {
			return core.ErrScopeMismatch
		}
		return nil
	})
	if e != nil {
		return empty, e
	}
	p, e := port.Read(ctx, i.Files, meta)
	if e != nil {
		return empty, e
	}
	if p.Identity != expected || p.ID() != id || p.Validate() != nil {
		return empty, core.ErrRecoveryPackageInvalid
	}
	return p, nil
}
