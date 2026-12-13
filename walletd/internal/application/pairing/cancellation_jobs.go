package pairing

import (
	"context"
	"errors"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

// Only an unopened receipt can start MPC. An expired approval can still be
// used to identify and recover the result of a previously opened session.
func cancellationPhase(state m.State, expiry, now identity.MessageTime) string {
	switch state {
	case "", m.Created:
		if now >= expiry {
			return "EXPIRED"
		}
		return "ACCEPTED"
	case m.Opening, m.Authenticated, m.Running:
		return "SIGNING"
	default:
		return "RESULT_UNAVAILABLE"
	}
}

func (n *TaskParticipant) PendingCancellations(ctx context.Context, after string, limit int) (refs []job.JobRef, err error) {
	s := n.s
	if s.d.Role != core.RoleLocal {
		return nil, core.ErrScopeMismatch
	}
	if _, e := n.lease(ctx); e != nil {
		return nil, e
	}
	err = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		var e error
		refs, e = tx.DeviceRecovery().PendingCancellations(tx.Context(), s.d.Instance, s.d.Environment, after, limit)
		return e
	})
	return
}

// Reconstruct the exact task from the signed Owner batch and the mirrored B
// receipt. Once an opening exists, only its original result may be recovered.
func (n *TaskParticipant) ResumeCancellation(ctx context.Context, ref job.JobRef) error {
	s := n.s
	if ref.Validate() != nil || s.d.Role != core.RoleLocal || ref.Wallet.InstanceID != s.d.Instance || ref.Environment != s.d.Environment {
		return core.ErrScopeMismatch
	}
	var d m.Descriptor
	var pair, remote string
	var start, done bool
	err := s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		item, e := tx.DeviceRecovery().Cancellation(c, ref.Wallet, ref.RequestID)
		if e != nil {
			return e
		}
		if e = n.verifyCancellation(c, tx, item.Batch, item.Proof); e != nil {
			return e
		}
		x, op, cfg, e := n.recoveryGeneration(c, tx, ref.Wallet)
		if e != nil {
			return e
		}
		if item.Batch.Local != s.d.Instance || item.Batch.Config != cfg || item.Batch.Recovery != x.Intent.Freeze.ID || item.Batch.Policy != x.Intent.Freeze.Policy {
			return core.ErrScopeMismatch
		}
		var grant SignAuthorization
		d, grant, e = n.rebuiltSign(c, tx, ref.RequestID)
		if e != nil {
			return e
		}
		if _, e = n.checkedCancelPlan(item, grant); e != nil {
			return e
		}
		for _, kind := range []peering.Kind{peering.ResultReceived, peering.QuotaDecision} {
			if _, e = tx.Peering().Get(c, s.d.Instance, kind, ref.RequestID); e == nil {
				done = true
				return nil
			} else if !errors.Is(e, core.ErrNotFound) {
				return e
			}
		}
		row, e := tx.MPCSessions().Get(c, d.Scope.SessionID)
		if e != nil && !errors.Is(e, core.ErrNotFound) {
			return e
		}
		if e == nil && row.Record.Descriptor != d {
			return core.ErrScopeMismatch
		}
		now := identity.MessageTime(s.d.Now().UnixMilli())
		phase := cancellationPhase(row.Record.State, item.Batch.Expiry, now)
		if phase == "EXPIRED" || now < item.Proof.Message.IssuedAt {
			return core.ErrAuthenticationExpired
		}
		start = phase == "ACCEPTED"
		if start {
			if _, e = tx.MPCSessions().Commitment(c, ref.Wallet, ref.RequestID); e == nil {
				return core.ErrStorageFailure
			} else if !errors.Is(e, core.ErrNotFound) {
				return e
			}
		}
		if s.d.CheckConfigLease == nil {
			return core.ErrAuthorizationUnavailable
		}
		if e = s.d.CheckConfigLease(tx, ref.Wallet, cfg); e != nil {
			return e
		}
		pair, remote = op.Grant.Body.PairingID, string(item.Batch.Policy)
		return nil
	})
	if err != nil || done {
		return err
	}
	if start {
		runner, ok := s.caller.(interface {
			RunRecoverySign(context.Context, string, string, m.Descriptor) error
		})
		if !ok {
			return core.ErrAuthorizationUnavailable
		}
		// The imported receipt stays pending until A records the ACK. Give
		// delivery its own worker claim even if MPC used the entire first
		// claim. The next scan rechecks the durable session before fetching.
		runErr := runner.RunRecoverySign(ctx, pair, remote, d)
		if runErr == nil {
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		opened, lookupErr := n.StoredSession(ctx, d.Scope.SessionID)
		if lookupErr == nil && opened.Descriptor == d && opened.State != m.Created {
			// Even a local checkpoint failure may leave a deliverable result on B.
			return errors.Join(core.ErrSigningUncertain, runErr)
		}
		return runErr
	}
	return n.RecoverSign(ctx, ref)
}
