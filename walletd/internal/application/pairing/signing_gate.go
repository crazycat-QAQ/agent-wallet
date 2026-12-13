package pairing

import (
	"context"
	op "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/operations"

	"errors"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	"time"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/audit"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/signing"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/mpc"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

func (n *TaskParticipant) FinalGate(ctx context.Context, d m.Descriptor, input signing.ApprovedSigningInput) (out mpc.GateCommit, err error) {
	op.SignMark(ctx, op.GateEntered)
	defer func() {
		if recover() != nil {
			out, err = mpc.GateCommit{}, core.ErrSigningUncertain
		}
		if err != nil {
			out = mpc.GateCommit{}
			op.SignFailure(ctx, op.GateEntered, err)
		}
	}()
	if n == nil || n.s.d.Role != core.RolePolicy || ctx == nil || d.Scope.Operation.Kind != m.Sign || input.ValidateMPC() != nil {
		return out, core.ErrAuthorizationDenied
	}
	if n.s.d.BeginSpendAudit == nil || n.s.d.AppendCritical == nil || n.s.d.BeginJournal == nil || n.s.d.BeginExposure == nil || n.s.d.HashExposure == nil || len(n.s.d.OutboxDestinations) == 0 {
		return out, core.ErrAuthorizationUnavailable
	}
	trusted, e := n.SignParameters(ctx, d)
	if e != nil {
		return out, e
	}
	if input != trusted.Input {
		return out, core.ErrSigningInputMismatch
	}
	lease, e := n.lease(ctx)
	if e != nil {
		return out, e
	}
	auditor, e := n.s.d.BeginSpendAudit(ctx, lease)
	if e != nil {
		return out, e
	}
	defer auditor.Close()
	journalSession, e := n.s.d.BeginJournal(ctx, lease)
	if e != nil {
		return out, e
	}
	defer journalSession.Close()
	exposure, e := n.s.d.BeginExposure(ctx, lease)
	if e != nil {
		return out, e
	}
	defer exposure.Close()
	var record quota.GateRecord
	err = n.s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		if e := n.authorizeSign(tx.Context(), tx, d); e != nil {
			return e
		}
		return n.writeGate(tx.Context(), tx, auditor, journalSession, exposure, d, input, &record)
	})
	if err != nil {
		return n.refuseRepeat(ctx, d, input, err)
	}
	op.SignMark(ctx, op.GateCommitted)
	op.Event(ctx, op.FinalGate, op.Succeeded, d.Scope.Operation.RequestID)
	return gateCommit(d, input, record), nil
}

func (n *TaskParticipant) refuseRepeat(ctx context.Context, d m.Descriptor, input signing.ApprovedSigningInput, cause error) (mpc.GateCommit, error) {
	if !errors.Is(cause, core.ErrCommitUnknown) && !errors.Is(cause, core.ErrAlreadyExists) {
		return mpc.GateCommit{}, cause
	}
	var stored quota.GateRecord
	lookupCtx, stop := ctx, func() {}
	if errors.Is(cause, core.ErrCommitUnknown) && (ctx == nil || ctx.Err() != nil) {
		// The send context is already dead. This read cannot authorize another share.
		lookupCtx, stop = context.WithTimeout(context.Background(), 5*time.Second)
	}
	defer stop()
	lookup := n.s.d.Store.WithinTransaction(lookupCtx, func(tx storage.TxPorts) error {
		ref := job.JobRef{Environment: n.s.d.Environment, Wallet: core.WalletRef{InstanceID: n.s.d.Instance, WalletID: d.Scope.WalletID}, RequestID: d.Scope.Operation.RequestID}
		row, e := tx.Quota().Exposure(tx.Context(), ref)
		if e != nil {
			return e
		}
		stored = row
		return nil
	})
	if lookup == nil && stored.Exposure.Receipt.Request.SigningAttemptID == signing.MPCAttemptID(d.Scope.Operation.RequestID) && stored.Exposure.Receipt.Request.MPC != nil && stored.Exposure.Receipt.Request.MPC.SessionID == d.Scope.SessionID && [32]byte(stored.Exposure.Receipt.Request.PlanHash) == input.PlanHash {
		return mpc.GateCommit{}, core.ErrInvalidTransition
	}
	if errors.Is(cause, core.ErrCommitUnknown) {
		return mpc.GateCommit{}, core.ErrCommitUnknown
	}
	return mpc.GateCommit{}, cause
}

func (n *TaskParticipant) writeGate(ctx context.Context, tx storage.TxPorts, auditor SpendAuditSession, journalSession JournalSigner, exposure ExposureSigner, d m.Descriptor, input signing.ApprovedSigningInput, record *quota.GateRecord) error {
	_, grant, e := n.rebuiltSign(ctx, tx, d.Scope.Operation.RequestID)
	if e != nil {
		return e
	}
	if input.RequestID != d.Scope.Operation.RequestID || input.PlanHash != [32]byte(d.Scope.Operation.PlanHash) || input.ActiveConfigID != d.Scope.Operation.ActiveConfigID || input.AuthorizationReceiptHash != [32]byte(d.Scope.Operation.AuthorizationReceiptHash) || input.RequestProofHash != [32]byte(d.Scope.Operation.RequestProofHash) || input.ReservationID != grant.Entry.ID || input.AuthorizationKind != d.Scope.Operation.AuthorizationKind {
		return core.ErrSigningInputMismatch
	}
	session, e := tx.MPCSessions().Get(ctx, d.Scope.SessionID)
	if e != nil {
		return e
	}
	if session.Record.State != m.Running || session.Record.Descriptor != d {
		return core.ErrInvalidTransition
	}
	ref := grant.Entry.Ref
	entry, e := tx.Quota().Get(ctx, ref)
	if e != nil {
		return e
	}
	if e := n.s.d.Networks.Check(entry.Plan.Binding.Selection, entry.EVM); e != nil {
		return e
	}
	if entry.State == quota.Exposed {
		return core.ErrAlreadyExists
	}
	snap, e := tx.Quota().Snapshot(ctx, quota.ScopeOf(ref))
	if e != nil {
		return e
	}
	if entry.EVM.FeeContract == evm.AdditiveEstimateV1 && entry.Source == quota.SourceRecoveryCancel {
		cancel, err := tx.DeviceRecovery().Cancellation(ctx, ref.Wallet, entry.ID)
		if err != nil {
			return err
		}
		used, _, err := recoveryGasUsage(ctx, tx, snap, cancel.Batch.Recovery, nil, quota.Zero())
		if err != nil {
			return err
		}
		if quota.Compare(used, cancel.Batch.TotalGas) > 0 {
			return quota.Insufficient
		}
	} else if entry.EVM.FeeContract == evm.AdditiveEstimateV1 {
		// Another nonce can settle above its estimate after this reservation.
		fields, err := n.s.SigningPolicy(ctx, tx, ref.Wallet, grant.Config)
		if err != nil {
			return err
		}
		if _, err = quota.Assess(fields.Rules, snap, entry, n.s.d.Now().UTC(), true); err != nil {
			return err
		}
	}
	for _, other := range snap.Entries {
		if other.Slot.Account == entry.Slot.Account && other.Slot.Nonce == entry.Slot.Nonce && other.State == quota.Settled {
			return core.ErrInvalidTransition
		}
	}
	attempt := signing.MPCAttemptID(ref.RequestID)
	request := quota.LockExposureRequest{Ref: ref, ReservationID: entry.ID, AuthorizationHash: quota.Hash(d.Scope.Operation.AuthorizationReceiptHash), PlanHash: entry.Plan.Hash, SigningAttemptID: attempt, Mode: core.WalletMPC2of2, MPC: &quota.MPCCheckpoint{SessionID: d.Scope.SessionID, ActiveConfigID: d.Scope.Operation.ActiveConfigID, Hash: [32]byte(session.Record.DescriptorHash)}}
	now := n.s.d.Now().UTC()
	if !core.ValidTime(now) || !now.Before(entry.ValidUntil) || now.Before(entry.CreatedAt) {
		return core.ErrInvalidTransition
	}
	receipt := quota.ExposureReceipt{Version: 1, Request: request, Reservation: entry, Sequence: snap.Head.Version + 1, JobVersion: 4, Authority: exposure.Identity(), LockedAt: now}
	if receipt.Authority.Actor != core.RolePolicy || receipt.Validate() != nil {
		return core.ErrSigningInputMismatch
	}
	signed, e := exposure.SignExposure(ctx, tx, receipt)
	if e != nil {
		return e
	}
	hash, e := n.s.d.HashExposure(signed)
	if e != nil {
		return e
	}
	chain := audit.Chain{Environment: ref.Environment, Wallet: ref.Wallet, Actor: core.RolePolicy}
	if e = auditor.Append(ctx, tx, audit.Request{Chain: chain, EventID: quota.EventID(ref, "gate"), Fact: audit.Fact{Kind: audit.ExposureLocked, SubjectID: ref.RequestID, Version: receipt.Sequence, StateHash: [32]byte(hash)}}); e != nil {
		return e
	}
	if e = tx.Outbox().Enqueue(ctx, chain, quota.EventID(ref, "gate"), n.s.d.OutboxDestinations, n.s.d.Now().UTC()); e != nil {
		return e
	}
	if _, e = n.s.d.AppendCritical(ctx, tx, journalSession, chain, quota.EventID(ref, "gate")); e != nil {
		return e
	}
	locked, e := tx.Quota().LockMPC(ctx, snap.Head, signed)
	if e != nil {
		return e
	}
	*record = locked
	return ctx.Err()
}

func gateCommit(d m.Descriptor, input signing.ApprovedSigningInput, record quota.GateRecord) mpc.GateCommit {
	return mpc.GateCommit{Input: input, SessionID: d.Scope.SessionID, ExposureReceipt: identity.MessageDigest(record.ExposureHash), JournalHead: identity.MessageDigest(record.JournalHash), Version: record.Version, CommittedAt: record.Exposure.Receipt.LockedAt}
}
