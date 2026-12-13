package management

import (
	"context"
	"errors"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/audit"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/management"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"

	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

func (s *Service) PendingFinality(ctx context.Context, after string, pageSize int) (refs []job.JobRef, err error) {
	err = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		var e error
		refs, e = tx.Quota().PendingLocal(tx.Context(), s.d.Instance, s.d.Environment, after, pageSize)
		return e
	})
	return
}

// Scheduled reads use the instance lease, durable exposure and server-selected
// RPC only. They never manufacture an Agent request or open a signing handle.
func (s *Service) PollFinality(ctx context.Context, ref job.JobRef) error {
	if ref.Validate() != nil || ref.Wallet.InstanceID != s.d.Instance || ref.Environment != s.d.Environment {
		return core.ErrScopeMismatch
	}
	if e := s.enter(ctx); e != nil {
		return e
	}
	lease := s.instance
	s.leave()
	if lease.Validate() != nil {
		return core.ErrInstanceSealed
	}
	var entry quota.Entry
	var expected evm.TransactionHash
	e := s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		w, e := tx.Wallets().Get(c, ref.Wallet)
		if e != nil {
			return e
		}
		if w.Mode != core.WalletLocalHD {
			return core.ErrScopeMismatch
		}
		if e = tx.AuthorityStateRecoveryGuard().CheckSigning(c, core.RoleLocal); e != nil {
			return e
		}
		entry, e = tx.Quota().Get(c, ref)
		if e != nil {
			return e
		}
		if entry.State != quota.Exposed {
			return nil
		}
		if e = tx.Quota().Verify(c, ref); e != nil {
			return e
		}
		record, e := s.readFact(c, tx, audit.Chain{Environment: ref.Environment, Wallet: ref.Wallet, Actor: core.RoleLocal}, model.Event("mgmt-txhash-", core.OperationID(ref.RequestID)))
		if errors.Is(e, core.ErrNotFound) {
			return nil
		}
		if e != nil {
			return e
		}
		if record.Event.Fact.Kind != audit.SignedPayloadStored {
			return core.ErrStorageFailure
		}
		expected = evm.NewTransactionHash(record.Event.Fact.StateHash)
		return nil
	})
	if e != nil || entry.State != quota.Exposed {
		return e
	}
	service := s.d.Reconcilers[entry.Plan.Binding.Selection]
	if service == nil {
		return core.ErrAuthorizationUnavailable
	}
	_, e = service.ReconcileExpected(ctx, lease, ref, expected)
	return e
}
