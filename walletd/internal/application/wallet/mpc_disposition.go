package wallet

import (
	"context"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

func (s *MPCCreation) Retirement(ctx context.Context, tx storage.TxPorts, r m.Record) (storage.KeygenRetirement, error) {
	var zero storage.KeygenRetirement
	if e := tx.MPCConfigs().NoResult(ctx, r); e != nil {
		return zero, e
	}
	a, e := tx.MPCConfigs().Disposition(ctx, r, core.RoleLocal)
	if e != nil {
		return zero, e
	}
	b, e := tx.MPCConfigs().Disposition(ctx, r, core.RolePolicy)
	if e != nil {
		return zero, e
	}
	if a.Nomination != b.Nomination {
		return zero, core.ErrScopeMismatch
	}
	return storage.KeygenRetirement{Nomination: a.Nomination, Local: a.Proof, Policy: b.Proof}, nil
}
