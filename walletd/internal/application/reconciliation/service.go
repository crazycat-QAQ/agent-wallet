package reconciliation

import (
	"context"
	"errors"
	auditapp "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/audit"
	journalapp "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/journal"
	audit "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/audit"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	outbox "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/outbox"
	quota "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/reconciliation"
	secret "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	ports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/evm"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"time"
)

type Dependencies struct {
	Store          storage.UnitOfWork
	Reader         ports.ReadOnlyRPC
	Verifier       ports.ChainEvidenceVerifier
	Codec          ports.ReconciliationCodec
	Audit          *auditapp.Service
	AuditRuntime   auditapp.Runtime
	Journal        *journalapp.Service
	JournalRuntime journalapp.Runtime
	Destinations   []outbox.Destination
	Now            func() time.Time
}
type Service struct {
	d      Dependencies
	serial chan struct{}
}

func New(d Dependencies) (*Service, error) {
	if d.Store == nil || d.Reader == nil || d.Verifier == nil || d.Codec == nil || d.Audit == nil || d.AuditRuntime == nil || d.Journal == nil || d.JournalRuntime == nil || d.Now == nil || len(d.Destinations) == 0 || len(d.Destinations) > 32 || evm.ValidateSelection(d.Reader.Selection()) != nil {
		return nil, core.ErrInvalidArgument
	}
	seen := map[string]bool{}
	for _, v := range d.Destinations {
		if v.Validate() != nil || seen[v.ID] {
			return nil, core.ErrInvalidArgument
		}
		seen[v.ID] = true
	}
	d.Destinations = append([]outbox.Destination(nil), d.Destinations...)
	return &Service{d, make(chan struct{}, 1)}, nil
}

type candidate struct {
	ref  job.JobRef
	plan evm.TransactionPlan
}
type group struct {
	slot       evm.NonceSlot
	plan       evm.TransactionPlan
	queryRef   job.JobRef
	start      uint64
	candidates []candidate
	finalized  *model.FinalizedRecord
}

func sameCandidates(a, b []candidate) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].ref != b[i].ref || !a[i].plan.Equal(b[i].plan) {
			return false
		}
	}
	return true
}

// Finality does not remove an account quarantine. In particular, retries and
// successful later slots must not advertise recovery that was never authorized.
func recoveryBlocker(ctx context.Context, tx storage.TxPorts, out model.Blocker) (model.Blocker, error) {
	reason, err := tx.Reconciliation().QuarantineReason(ctx, out.Slot.Account)
	if err != nil {
		return model.Blocker{}, err
	}
	if reason != "" {
		out.Phase, out.Reason, out.Action, out.AppendBlocked = "RECOVERY_REQUIRED", reason, "owner-review-required", true
	}
	return out, nil
}

// Legacy single-transaction finality remains authoritative evidence. A new
// group result may extend its finality anchor, but cannot silently choose a
// different execution or receipt and book a second winner for the same nonce.
func conflictingLegacyFinality(ctx context.Context, tx storage.TxPorts, snapshot quota.Snapshot, slot quota.Slot, winner *job.JobRef, execution quota.EVMFinalized) (bool, error) {
	for _, entry := range snapshot.Entries {
		if entry.Slot != slot || entry.State != quota.Settled {
			continue
		}
		old, err := tx.Quota().Settlement(ctx, entry.Ref)
		if err != nil {
			return false, err
		}
		v := old.EVM
		if winner == nil || old.Ref != *winner || v.Fees != execution.Fees || v.FeeContract != execution.FeeContract || v.TransactionHash != execution.TransactionHash || v.ReceiptBlock != execution.ReceiptBlock || v.Success != execution.Success || v.ActualGas != execution.ActualGas || v.OuterValueSpent != execution.OuterValueSpent || v.TokenTransferProven != execution.TokenTransferProven {
			return true, nil
		}
	}
	return false, nil
}

func (s *Service) collect(ctx context.Context, tx storage.TxPorts, ref job.JobRef) (out group, err error) {
	var anchor evm.NonceLeaseRef
	var resource quota.Slot
	p, e := tx.Transactions().GetPrepared(ctx, ref)
	if e == nil {
		l, e := tx.Nonces().Get(ctx, evm.NonceLeaseRef{Wallet: ref.Wallet, RequestID: ref.RequestID})
		if e != nil {
			return out, e
		}
		n, _ := l.Nonce.Uint64()
		anchor = l.Ref
		resource = quota.Slot{Account: l.Account, Nonce: n, Generation: l.Generation}
		out.plan = p.Plan
		out.queryRef = ref
	} else if errors.Is(e, core.ErrNotFound) {
		r, e := tx.Replacements().Get(ctx, ref)
		if e != nil {
			return out, e
		}
		anchor = r.Anchor
		resource = r.Slot
		out.plan = r.Plan
		out.queryRef = r.Ref
	} else {
		return out, e
	}
	n, _ := evm.NewNonce(resource.Nonce)
	out.slot, e = tx.Nonces().Slot(ctx, resource.Account, n)
	if e != nil {
		return out, e
	}
	if out.slot.Lease != anchor || out.slot.Generation != resource.Generation {
		return out, core.ErrVersionConflict
	}
	if out.plan.Header().Binding.Selection != s.d.Reader.Selection() {
		return out, core.ErrScopeMismatch
	}
	l, e := tx.Nonces().Get(ctx, anchor)
	if e != nil {
		return out, e
	}
	out.start = l.ObservedBlock.Number
	old, e := tx.Reconciliation().Finalized(ctx, resource.Account, n)
	if e == nil {
		out.finalized = &old
		return out, nil
	}
	if !errors.Is(e, core.ErrNotFound) {
		return out, e
	}
	rootRef := ref
	rootRef.RequestID = anchor.RequestID
	root, e := tx.Transactions().GetPrepared(ctx, rootRef)
	if e == nil {
		if _, e = tx.Quota().Exposure(ctx, rootRef); e == nil {
			out.candidates = append(out.candidates, candidate{rootRef, root.Plan})
		} else if !errors.Is(e, core.ErrNotFound) {
			return out, e
		}
	} else if !errors.Is(e, core.ErrNotFound) {
		return out, e
	}
	variants, e := tx.Replacements().ForSlot(ctx, anchor, resource.Generation)
	if e != nil {
		return out, e
	}
	for _, r := range variants {
		if _, e := tx.Replacements().Certificate(ctx, r.Ref, "EXPOSURE"); e == nil {
			out.candidates = append(out.candidates, candidate{r.Ref, r.Plan})
		} else if !errors.Is(e, core.ErrNotFound) {
			return out, e
		}
	}
	if len(out.candidates) > 0 {
		out.plan = out.candidates[0].plan
		out.queryRef = out.candidates[0].ref
		for _, c := range out.candidates {
			if c.ref == ref {
				out.plan = c.plan
				out.queryRef = c.ref
				break
			}
		}
	}
	return out, nil
}

// Observer is a consumer-owned transactional authorization/event participant.
// Internal workers use Reconcile; authenticated API uses ReconcileObserved.
type Observer interface {
	CheckReconcile(context.Context, storage.TxPorts, job.JobRef) error
	RecordObservation(context.Context, storage.TxPorts, model.Observation) error
}

func (s *Service) Reconcile(ctx context.Context, lease secret.InstanceUnlockLease, ref job.JobRef) (model.Outcome, error) {
	return s.reconcile(ctx, lease, ref, evm.TransactionHash{}, nil)
}
func (s *Service) ReconcileExpected(ctx context.Context, lease secret.InstanceUnlockLease, ref job.JobRef, expected evm.TransactionHash) (model.Outcome, error) {
	return s.reconcile(ctx, lease, ref, expected, nil)
}
func (s *Service) ReconcileObserved(ctx context.Context, lease secret.InstanceUnlockLease, ref job.JobRef, expected evm.TransactionHash, o Observer) (model.Outcome, error) {
	if o == nil {
		return model.Outcome{}, core.ErrInvalidArgument
	}
	return s.reconcile(ctx, lease, ref, expected, o)
}
func (s *Service) reconcile(ctx context.Context, lease secret.InstanceUnlockLease, ref job.JobRef, expected evm.TransactionHash, observer Observer) (out model.Outcome, err error) {
	defer func() {
		if recover() != nil {
			err = core.ErrAuthorizationUnavailable
		}
		if err != nil {
			out = model.Outcome{}
		}
	}()
	if s == nil || ctx == nil || ref.Validate() != nil || lease.Validate() != nil || lease.InstanceID != ref.Wallet.InstanceID {
		return out, core.ErrInvalidArgument
	}
	select {
	case s.serial <- struct{}{}:
		defer func() { <-s.serial }()
	case <-ctx.Done():
		return out, ctx.Err()
	}
	within := func(c context.Context, fn func(storage.TxPorts) error) error {
		return s.d.Store.WithinTransaction(c, func(tx storage.TxPorts) error {
			if observer != nil {
				if e := observer.CheckReconcile(tx.Context(), tx, ref); e != nil {
					return e
				}
			}
			if e := fn(tx); e != nil {
				return e
			}
			if observer != nil {
				return observer.CheckReconcile(tx.Context(), tx, ref)
			}
			return nil
		})
	}
	var initial group
	err = within(ctx, func(tx storage.TxPorts) error { var e error; initial, e = s.collect(tx.Context(), tx, ref); return e })
	if err != nil {
		return
	}
	if initial.finalized != nil {
		out.Finalized = initial.finalized
		old := initial.finalized.Body
		header, e := s.d.Reader.Header(ctx, evm.BlockRequest{Tag: evm.BlockByNumber, Number: old.EVM.ReceiptBlock.Number})
		if e != nil {
			return out, e
		}
		err = within(ctx, func(tx storage.TxPorts) error {
			if header.Reference != old.EVM.ReceiptBlock {
				if e := tx.Reconciliation().Quarantine(tx.Context(), old.Slot.Account, "FINALITY_CONTRADICTION"); e != nil {
					return e
				}
			}
			var e error
			out.Blocker, e = recoveryBlocker(tx.Context(), tx, model.Blocker{Slot: initial.slot, Phase: "FINALIZED", Reason: "NONCE_PERMANENTLY_CONSUMED", Action: "continue-at-next-nonce", Finalized: initial.finalized})
			return e
		})
		return
	}
	query := evm.EvidenceQuery{Plan: initial.plan, ObservationStart: initial.start, ExpectedHash: expected}
	started := s.d.Now().UTC()
	evidence, e := s.d.Verifier.Verify(ctx, query)
	if e != nil {
		return out, e
	}
	var winner *job.JobRef
	if evidence.State == evm.EvidenceFinalizedSuccess || evidence.State == evm.EvidenceFinalizedRevert {
		for _, c := range initial.candidates {
			if quota.SameTransaction(c.plan, evidence.Transaction) {
				x := c.ref
				winner = &x
				if !query.Plan.Equal(c.plan) {
					query = evm.EvidenceQuery{Plan: c.plan, ObservationStart: initial.start, ExpectedHash: evidence.Transaction.Hash}
					evidence, e = s.d.Verifier.Verify(ctx, query)
					if e != nil {
						return out, e
					}
				}
				break
			}
		}
	}
	value, _ := initial.slot.Nonce.Uint64()
	resource := quota.Slot{Account: initial.slot.Account, Nonce: value, Generation: initial.slot.Generation}
	observation := model.Observation{FeeConflict: evidence.FeeConflict, Slot: resource, Anchor: initial.slot.Lease, State: evidence.State, Reason: evidence.Reason, Head: evidence.ObservedHead, FinalityAnchor: evidence.FinalityAnchor, ReceiptBlock: evidence.Receipt.Block, ObservedAt: started}
	if evidence.Transaction.Hash.Validate() == nil {
		observation.TransactionHash, _ = evidence.Transaction.Hash.Bytes32()
	}
	if evidence.State != evm.EvidenceFinalizedSuccess && evidence.State != evm.EvidenceFinalizedRevert {
		err = within(ctx, func(tx storage.TxPorts) error {
			old, e := tx.Reconciliation().Latest(tx.Context(), observation.Slot.Account, initial.slot.Nonce)
			if e == nil {
				candidate := observation
				candidate.ObservedAt = old.ObservedAt
				if candidate == old {
					observation = old
				}
			} else if !errors.Is(e, core.ErrNotFound) {
				return e
			}
			if e := tx.Reconciliation().Observe(tx.Context(), observation); e != nil {
				return e
			}
			if observer != nil {
				if e = observer.RecordObservation(tx.Context(), tx, observation); e != nil {
					return e
				}
			}
			out.Blocker, e = recoveryBlocker(tx.Context(), tx, model.Blocker{Slot: initial.slot, Phase: "WAITING_FOR_CHAIN_EVIDENCE", Reason: string(evidence.Reason), Action: "wait-or-rebroadcast-same-bytes", Latest: &observation})
			return e
		})
		if err != nil {
			return
		}
		out.Observation = &observation
		return out, nil
	}
	execution, e := quota.FinalEvidence(query, evidence)
	if e != nil {
		return out, e
	}
	if winner != nil {
		if evidence.Relation != evm.RelationOriginal || !quota.SameTransaction(query.Plan, evidence.Transaction) || query.Plan.OperationKind() == evm.ERC20Transfer && execution.Success && !execution.TokenTransferProven {
			return out, core.ErrAuthorizationUnavailable
		}
	}
	auditSession, e := s.d.AuditRuntime.BeginAudit(ctx, lease)
	if e != nil {
		return out, e
	}
	defer auditSession.Close()
	journalSession, e := s.d.JournalRuntime.BeginJournal(ctx, lease)
	if e != nil {
		return out, e
	}
	defer journalSession.Close()
	err = within(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		current, e := s.collect(c, tx, ref)
		if e != nil {
			return e
		}
		if current.finalized != nil {
			out.Finalized = current.finalized
			out.Blocker, e = recoveryBlocker(c, tx, model.Blocker{Slot: current.slot, Phase: "FINALIZED", Reason: "NONCE_PERMANENTLY_CONSUMED", Action: "continue-at-next-nonce", Finalized: current.finalized})
			return e
		}
		// A new Gate can add an executable candidate without changing the
		// physical slot version. Its identity cannot be decided from the old RPC
		// query snapshot; reject before writing and let the original request retry.
		if current.slot != initial.slot || !sameCandidates(initial.candidates, current.candidates) {
			return core.ErrVersionConflict
		}
		snapshot, e := tx.Quota().Snapshot(c, quota.ScopeOf(ref))
		if e != nil {
			return e
		}
		for _, entry := range snapshot.Entries {
			if e = tx.Quota().Verify(c, entry.Ref); e != nil {
				return e
			}
		}
		conflict, e := conflictingLegacyFinality(c, tx, snapshot, resource, winner, execution)
		if e != nil {
			return e
		}
		if conflict {
			if e = tx.Reconciliation().Quarantine(c, resource.Account, "FINALITY_CONTRADICTION"); e != nil {
				return e
			}
			out.Blocker, e = recoveryBlocker(c, tx, model.Blocker{Slot: current.slot})
			return e
		}
		now := s.d.Now().UTC()
		if !core.ValidTime(now) || now.Before(snapshot.Head.UpdatedAt) {
			return core.ErrInvalidTransition
		}
		final := model.Finality{Slot: resource, Anchor: initial.slot.Lease, SlotVersion: initial.slot.Version, QueryRef: initial.queryRef, QueryPlan: query.Plan, Winner: winner, EVM: execution, QuotaHead: snapshot.Head, AcceptedAt: now}
		if winner != nil {
			final.QueryRef = *winner
			for _, entry := range snapshot.Entries {
				if entry.Slot != resource {
					continue
				}
				hash, e := model.EntryHash(entry)
				if e != nil {
					return e
				}
				disposition := model.AlreadyReleased
				switch entry.State {
				case quota.Reserved:
					disposition = model.UnsignedSuperseded
				case quota.Exposed:
					disposition = model.Superseded
					if entry.Ref == *winner {
						disposition = model.Executed
					}
				case quota.Settled:
					disposition = model.AlreadySettled
				}
				final.Resolutions = append(final.Resolutions, model.Resolution{Ref: entry.Ref, EntryHash: hash, Previous: entry.State, PreviousVersion: entry.Version, Disposition: disposition})
			}
		}
		hash, e := s.d.Codec.HashFinality(final)
		if e != nil {
			return e
		}
		eventRef := ref
		eventRef.RequestID = final.Anchor.RequestID
		event := quota.EventID(eventRef, "nonce-finalized")
		chain := audit.Chain{Environment: ref.Environment, Wallet: ref.Wallet, Actor: core.RoleLocal}
		if _, e = s.d.Audit.Append(c, tx, auditSession, audit.Request{Chain: chain, EventID: event, Fact: audit.Fact{Kind: audit.Settled, SubjectID: final.Anchor.RequestID, Version: final.SlotVersion + 1, StateHash: hash}}); e != nil {
			return e
		}
		if e = tx.Outbox().Enqueue(c, chain, event, s.d.Destinations, s.d.Now()); e != nil {
			return e
		}
		device, e := s.d.Journal.Append(c, tx, journalSession, chain, event)
		if e != nil {
			return e
		}
		record := model.FinalizedRecord{Body: final, Hash: hash, Device: device}
		if e = tx.Reconciliation().Finalize(c, current.slot, record); e != nil {
			return e
		}
		out.Finalized = &record
		finalizedSlot := current.slot
		finalizedSlot.State = evm.NonceFinalized
		finalizedSlot.Version++
		out.Blocker, e = recoveryBlocker(c, tx, model.Blocker{Slot: finalizedSlot, Phase: "FINALIZED", Reason: "NONCE_PERMANENTLY_CONSUMED", Action: "continue-at-next-nonce", Finalized: &record})
		return e
	})
	return
}

// Status queries trusted account counters and the bounded local blocker view;
// they do not create a Plan, sign, release quota or broadcast.
func (s *Service) Status(ctx context.Context, ref job.JobRef) (out model.Blocker, err error) {
	if s == nil || ctx == nil || ref.Validate() != nil {
		return out, core.ErrInvalidArgument
	}
	var g group
	err = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error { var e error; g, e = s.collect(tx.Context(), tx, ref); return e })
	if err != nil {
		return
	}
	header, e := s.d.Reader.Header(ctx, evm.BlockRequest{Tag: evm.BlockLatest})
	if e != nil {
		return out, e
	}
	account, e := s.d.Reader.Account(ctx, g.slot.Account.Address, header.Reference.Number)
	if e != nil {
		return out, e
	}
	if account.At != header.Reference || account.PendingNonce < account.ConfirmedNonce || account.Balance.Validate() != nil {
		return out, evm.ErrRPCResponse
	}
	err = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		var e error
		out, e = tx.Reconciliation().Blocker(tx.Context(), g.slot.Account, account.ConfirmedNonce, account.PendingNonce, s.d.Now().UTC())
		return e
	})
	if err == nil && out.Phase == "SAFE_HOLE" && account.Balance.IsZero() {
		out.Reason = "INSUFFICIENT_BALANCE"
		out.Action = "fund-wallet-and-authorize-finite-repair"
	}
	return
}
