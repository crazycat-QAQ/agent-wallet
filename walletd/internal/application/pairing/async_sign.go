package pairing

import (
	"context"
	"errors"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	op "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/operations"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

func (n *TaskParticipant) PendingAsyncMPC(ctx context.Context, after string, limit int) (refs []job.JobRef, err error) {
	if n.s.d.Role != core.RoleLocal {
		return nil, core.ErrScopeMismatch
	}
	lease, err := n.lease(ctx)
	if err != nil || lease.Validate() != nil {
		return nil, core.ErrInstanceSealed
	}
	err = n.s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		var err error
		refs, err = tx.Transactions().PendingAsyncMPC(tx.Context(), n.s.d.Instance, n.s.d.Environment, after, limit, n.s.d.Now())
		return err
	})
	return
}

func (n *TaskParticipant) ResumeAsyncMPC(ctx context.Context, ref job.JobRef) error {
	if ref.Validate() != nil || n.s.d.Role != core.RoleLocal || ref.Environment != n.s.d.Environment || ref.Wallet.InstanceID != n.s.d.Instance {
		return core.ErrScopeMismatch
	}
	release, err := op.Enter(ctx, op.Wallet, string(ref.Wallet.WalletID))
	if err != nil {
		return err
	}
	defer release()
	err = n.s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		queued, err := tx.Transactions().AsyncMPCConfirmation(tx.Context(), ref)
		if err != nil {
			return err
		}
		if !queued {
			return core.ErrInvalidTransition
		}
		return nil
	})
	if err != nil {
		return err
	}
	_, status, err := n.ReserveSigning(ctx, ref)
	if err != nil {
		if ctx.Err() == nil {
			if saveErr := n.rememberWalletBlock(ctx, ref); saveErr != nil {
				return errors.Join(err, saveErr)
			}
		}
		return err
	}
	if status != "EXPOSED" {
		return core.ErrSigningUncertain
	}
	_, err = n.PublishSign(ctx, ref)
	return err
}
