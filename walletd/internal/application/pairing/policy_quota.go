package pairing

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/reconciliation"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/audit"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	ports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/evm"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

func (n *TaskParticipant) PendingQuota(c context.Context, after string, pageSize int) (refs []job.JobRef, err error) {
	if n.s.d.Role != core.RolePolicy {
		return nil, core.ErrScopeMismatch
	}
	l, e := n.lease(c)
	if e != nil || l.Validate() != nil {
		return nil, core.ErrInstanceSealed
	}
	err = n.s.d.Store.WithinTransaction(c, func(tx storage.TxPorts) error {
		var e error
		refs, e = tx.Quota().PendingMPC(tx.Context(), n.s.d.Instance, n.s.d.Environment, after, pageSize)
		return e
	})
	return
}

// Waiting for normal chain progress keeps the reservation intact. A successful
// background poll should revisit it at the next tick, while failed RPC or
// storage operations retain the worker's normal backoff.
var errQuotaPending = fmt.Errorf("awaiting quota evidence: %w", core.ErrAuthorizationUnavailable)

func (n *TaskParticipant) PollPolicyQuota(ctx context.Context, ref job.JobRef, verifiers map[chain.Selection]ports.ChainEvidenceVerifier) error {
	err := n.ReconcilePolicyQuota(ctx, ref, verifiers)
	if errors.Is(err, errQuotaPending) {
		return nil
	}
	return err
}

// ReconcilePolicyQuota reads immutable inputs in a snapshot, releases SQLite
// for the bounded RPC call, then rechecks the reservation and gate under CAS.
func (n *TaskParticipant) ReconcilePolicyQuota(ctx context.Context, ref job.JobRef, verifiers map[chain.Selection]ports.ChainEvidenceVerifier) error {
	s := n.s
	if s.d.Role != core.RolePolicy || ref.Validate() != nil || ref.Wallet.InstanceID != s.d.Instance || ref.Environment != s.d.Environment {
		return core.ErrScopeMismatch
	}
	var slot quota.Slot
	var query evm.EvidenceQuery
	var rec quota.MPCResolution
	var state quota.State
	e := s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		entry, e := tx.Quota().Get(c, ref)
		if e != nil {
			return e
		}
		if e = tx.Quota().Verify(c, ref); e != nil {
			return e
		}
		state = entry.State
		slot = entry.Slot
		if state == quota.Released || state == quota.Settled {
			return nil
		}
		receipt, e := n.signReceipt(c, tx, ref.RequestID)
		if e != nil {
			return e
		}
		rec = quota.MPCResolution{FeeContract: entry.EVM.FeeContract, Ref: ref, SessionID: signSessionID(receipt.Proof.Message.Header.BodyHash), PlanHash: entry.Plan.Hash}
		if state == quota.Reserved {
			// Absence of a final gate is evidence only in a current authority ledger.
			if e := tx.AuthorityStateRecoveryGuard().CheckSigning(c, core.RolePolicy); e != nil {
				return e
			}
			row, e := tx.MPCSessions().Get(c, rec.SessionID)
			if e != nil && !errors.Is(e, core.ErrNotFound) {
				return e
			}
			if e == nil && (row.Record.State == m.Unknown || row.Record.State == m.Aborted) {
				return nil
			}
			if errors.Is(e, core.ErrNotFound) {
				if w, x := tx.Wallets().Get(c, ref.Wallet); x == nil && w.State == core.WalletRecoveryLocked && entry.Source != quota.SourceRecoveryCancel {
					if _, e := tx.DeviceRecovery().Get(c, ref.Wallet); e != nil {
						return e
					}
					return nil
				} else if x != nil && !errors.Is(x, core.ErrNotFound) {
					return x
				}
			}
			if s.d.Now().Before(entry.ValidUntil) {
				return errQuotaPending
			}
			return nil
		}
		gate, e := tx.Quota().Exposure(c, ref)
		if e != nil {
			return e
		}
		rec.ExposureHash = gate.ExposureHash
		query, e = tx.Quota().MPCPlan(c, ref)
		if e != nil {
			return e
		}
		d, e := tx.Peering().Get(c, s.d.Instance, peering.ResultDelivery, ref.RequestID)
		if errors.Is(e, core.ErrNotFound) {
			return nil
		}
		if e != nil {
			return e
		}
		var v delivery
		if json.Unmarshal(d.Body.Payload, &v) != nil || v.Exposure != identity.MessageDigest(gate.ExposureHash) || v.Scope.Session != rec.SessionID || v.Scope.Plan != identity.MessageDigest(rec.PlanHash) || v.Expected == (identity.MessageDigest{}) {
			return core.ErrStorageFailure
		}
		query.ExpectedHash = evm.NewTransactionHash(v.Expected)
		return nil
	})
	if e != nil || state == quota.Released || state == quota.Settled {
		return e
	}
	if state == quota.Exposed {
		verifier := verifiers[query.Plan.Header().Binding.Selection]
		if verifier == nil {
			return core.ErrAuthorizationUnavailable
		}
		started := s.d.Now().UTC()
		v, e := verifier.Verify(ctx, query)
		if e != nil {
			return e
		}

		switch v.State {
		case evm.EvidenceUnknown, evm.EvidencePending, evm.EvidenceConfirming:
			obs := reconciliation.Observation{FeeConflict: v.FeeConflict, Slot: slot, Anchor: evm.NonceLeaseRef{Wallet: ref.Wallet, RequestID: ref.RequestID}, State: v.State, Reason: v.Reason, Head: v.ObservedHead, ObservedAt: started}
			if v.State == evm.EvidenceConfirming || v.Reason == evm.ReasonLegacyFeeExceeded {
				obs.ReceiptBlock = v.Receipt.Block
				obs.FinalityAnchor = v.FinalityAnchor
			}
			if (v.State != evm.EvidenceUnknown || v.Reason == evm.ReasonLegacyFeeExceeded) && v.Transaction.Hash.Validate() == nil {
				obs.TransactionHash, _ = v.Transaction.Hash.Bytes32()
			}
			if e := s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error { return tx.Quota().ObserveMPC(tx.Context(), ref, obs) }); e != nil {
				return e
			}
			if v.State == evm.EvidencePending || v.State == evm.EvidenceConfirming || v.Reason == evm.ReasonNotObserved {
				return errQuotaPending
			}
			return core.ErrAuthorizationUnavailable
		}
		final, e := quota.FinalEvidence(query, v)
		if e != nil {
			return e
		}
		// The winning authorized candidate settles every signed sibling in its own
		// transaction below. An unidentified external consumer stays quarantined.
		if v.Relation != evm.RelationOriginal || !quota.SameTransaction(query.Plan, v.Transaction) || query.Plan.OperationKind() == evm.ERC20Transfer && final.Success && !final.TokenTransferProven {
			return core.ErrAuthorizationUnavailable
		}
		rec.Final = &final
	}
	l, e := n.lease(ctx)
	if e != nil {
		return e
	}
	auditor, e := s.d.BeginSpendAudit(ctx, l)
	if e != nil {
		return e
	}
	defer auditor.Close()
	journal, e := s.d.BeginJournal(ctx, l)
	if e != nil {
		return e
	}
	defer journal.Close()
	return s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		entry, e := tx.Quota().Get(c, ref)
		if e != nil {
			return e
		}
		if entry.State == quota.Released || entry.State == quota.Settled {
			return tx.Quota().Verify(c, ref)
		}
		if entry.State != state {
			return core.ErrVersionConflict
		}
		snap, e := verifiedQuota(c, tx, quota.ScopeOf(ref))
		if e != nil {
			return e
		}
		rec.At = s.d.Now().UTC()
		rec.Sequence = snap.Head.Version + 1
		if state == quota.Reserved {
			row, e := tx.MPCSessions().Get(c, rec.SessionID)
			if e != nil && !errors.Is(e, core.ErrNotFound) {
				return e
			}
			if e == nil && !row.Record.State.Terminal() {
				if rec.At.Before(entry.ValidUntil) {
					return core.ErrInvalidTransition
				}
				next := row.Record
				next.State = m.Unknown
				next.Failure = m.LeaseExpired
				next.Version++
				next.UpdatedAt = identity.MessageTime(rec.At.UnixMilli())
				if e = tx.MPCSessions().CompareAndSet(c, row.Record, next); e != nil {
					return e
				}
			}
		}
		if rec.Final != nil && entry.Source == quota.SourceRecoveryCancel {
			rec.Cancel = true
		}
		if rec.Final != nil && entry.EVM.FeeContract == evm.AdditiveEstimateV1 {
			adjustment, err := n.feeAdjustment(c, tx, entry, snap, rec)
			if err != nil {
				return err
			}
			rec.Adjustment = &adjustment
		}
		if err := n.closeQuota(c, tx, auditor, journal, snap.Head, rec); err != nil {
			return err
		}
		if rec.Final == nil {
			return nil
		}
		head := snap.Head
		head.Version++
		head.UpdatedAt = rec.At
		for _, sibling := range snap.Entries {
			if sibling.Ref == ref || !sibling.Slot.SameNonce(entry.Slot) || sibling.State != quota.Exposed {
				continue
			}
			gate, e := tx.Quota().Exposure(c, sibling.Ref)
			if e != nil {
				return e
			}
			close := quota.MPCResolution{FeeContract: sibling.EVM.FeeContract, Ref: sibling.Ref, SessionID: gate.Exposure.Receipt.Request.MPC.SessionID, PlanHash: sibling.Plan.Hash, ExposureHash: gate.ExposureHash, Winner: ref.RequestID, Final: rec.Final, At: rec.At, Sequence: head.Version + 1}
			if e = n.closeQuota(c, tx, auditor, journal, head, close); e != nil {
				return e
			}
			head.Version++
		}
		return nil
	})
}

// Use the original authorized window even if W1 was subsequently frozen or
// the Owner installed a new policy. The transaction has already paid this fee.
func (n *TaskParticipant) feeAdjustment(c context.Context, tx storage.TxPorts, entry quota.Entry, snap quota.Snapshot, rec quota.MPCResolution) (quota.FeeAdjustment, error) {
	var zero quota.FeeAdjustment
	if entry.Source == quota.SourceRecoveryCancel {
		cancellation, err := tx.DeviceRecovery().Cancellation(c, entry.Ref.Wallet, entry.ID)
		if err != nil {
			return zero, err
		}
		actual, limit := rec.Final.ActualGas, cancellation.Batch.TotalGas
		used, held, err := recoveryGasUsage(c, tx, snap, cancellation.Batch.Recovery, &entry.Slot, actual)
		if err != nil {
			return zero, err
		}
		return quota.FeeAdjustment{Held: held, Additional: quota.Remaining(actual, held), Released: quota.Remaining(held, actual), WindowLimit: limit, WindowUsed: used, WindowExcess: quota.Remaining(used, limit)}, nil
	}
	record, err := tx.Peering().GetVersion(c, n.s.d.Instance, peering.PolicyRecord, string(entry.Ref.Wallet.WalletID), entry.PolicyVersion)
	if err != nil {
		return zero, err
	}
	var state policyState
	if json.Unmarshal(record.Body.Payload, &state) != nil {
		return zero, core.ErrStorageFailure
	}
	manifest, err := n.s.d.Policies.DecodeSignedManifest(state.Manifest)
	if err != nil {
		return zero, err
	}
	hash, err := n.s.d.Policies.HashManifest(manifest.Manifest)
	if err != nil || hash != entry.PolicyHash {
		return zero, core.ErrStorageFailure
	}
	rules := manifest.Manifest.Fields().Rules
	for _, rule := range rules.EVM {
		if rule.Selection == entry.Plan.Binding.Selection {
			return snap.Adjustment(entry, rec.Final.ActualGas, rule.GasBudget.PerWindow, rules.Window, rec.At)
		}
	}
	return zero, core.ErrStorageFailure
}
func (n *TaskParticipant) closeQuota(c context.Context, tx storage.TxPorts, auditor SpendAuditSession, journal JournalSigner, head quota.Head, rec quota.MPCResolution) error {
	hash, e := rec.Hash()
	if e != nil {
		return e
	}
	tag, kind := rec.Event()
	id := quota.EventID(rec.Ref, tag)
	chain := audit.Chain{Environment: rec.Ref.Environment, Wallet: rec.Ref.Wallet, Actor: core.RolePolicy}
	if e = auditor.Append(c, tx, audit.Request{Chain: chain, EventID: id, Fact: audit.Fact{Kind: kind, SubjectID: rec.Ref.RequestID, Version: rec.Sequence, StateHash: hash}}); e != nil {
		return e
	}
	if e = tx.Outbox().Enqueue(c, chain, id, n.s.d.OutboxDestinations, n.s.d.Now().UTC()); e != nil {
		return e
	}
	if _, e = n.s.d.AppendCritical(c, tx, journal, chain, id); e != nil {
		return e
	}
	return tx.Quota().ResolveMPC(c, head, rec)
}
