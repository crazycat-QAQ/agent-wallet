//go:build linux || darwin

package sqlite

import (
	"context"
	"reflect"
	"sync"
	"testing"

	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	quota "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	recon "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/reconciliation"
	replacement "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/replacement"
	signing "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/signing"
	evmports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/evm"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

type beforeReviewEvidence struct {
	base   evmports.ChainEvidenceVerifier
	before func()
	once   sync.Once
}

func (v *beforeReviewEvidence) Verify(ctx context.Context, q evm.EvidenceQuery) (evm.ChainEvidence, error) {
	v.once.Do(v.before)
	return v.base.Verify(ctx, q)
}

func TestChapterSevenReviewRejectsCandidateChangesDuringRPC(t *testing.T) {
	for _, winner := range []string{"original", "speedup"} {
		t.Run(winner, func(t *testing.T) {
			f := newReplacementFixture(t)
			p := exposedOriginal(t, f, "review-original")
			r := f.prepare(t, p, replacement.Speedup, nil, false, "review-speedup", "12", "2")
			r = f.confirm(t, r, "review-confirm")
			_, err := f.s.Reserve(context.Background(), f.q.lease, r.Ref)
			checkError(t, err, nil)
			state, err := f.s.Resolve(context.Background(), signing.SigningReference{Wallet: r.Ref.Wallet, RequestID: r.Ref.RequestID})
			checkError(t, err, nil)
			gate, err := f.s.LocalHDGate(f.q.lease, f.q.keys.j)
			checkError(t, err, nil)
			actual := p.Plan
			if winner == "speedup" {
				actual = r.Plan
			}
			s, _ := reconService(t, f.q, actual, "success", func(base evmports.ChainEvidenceVerifier) evmports.ChainEvidenceVerifier {
				return &beforeReviewEvidence{base: base, before: func() {
					// collect has finished. The new variant becomes executable while
					// the trusted RPC query is in progress, before it observes a winner.
					_, err := gate.Commit(context.Background(), state, "review-late-attempt")
					checkError(t, err, nil)
				}}
			})
			out, err := s.Reconcile(context.Background(), f.q.lease, p.Job.Ref)
			checkError(t, err, core.ErrVersionConflict)
			if !reflect.DeepEqual(out, recon.Outcome{}) {
				t.Fatal("stale candidate set published a final result")
			}
			checkError(t, f.q.h.f.s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
				for _, ref := range []signing.SigningReference{{Wallet: p.Job.Ref.Wallet, RequestID: p.Job.Ref.RequestID}, {Wallet: r.Ref.Wallet, RequestID: r.Ref.RequestID}} {
					j := p.Job.Ref
					j.RequestID = ref.RequestID
					entry, err := tx.Quota().Get(tx.Context(), j)
					if err != nil {
						return err
					}
					if entry.State != quota.Exposed {
						t.Fatal("stale query changed executable risk")
					}
				}
				lease, err := tx.Nonces().Get(tx.Context(), evm.NonceLeaseRef{Wallet: p.Job.Ref.Wallet, RequestID: p.Job.Ref.RequestID})
				if err != nil {
					return err
				}
				_, err = tx.Reconciliation().Finalized(tx.Context(), lease.Account, lease.Nonce)
				checkError(t, err, core.ErrNotFound)
				_, err = tx.Nonces().Cursor(tx.Context(), lease.Account)
				return err // No false external-execution quarantine.
			}), nil)
			out, err = s.Reconcile(context.Background(), f.q.lease, p.Job.Ref)
			checkError(t, err, nil)
			want := p.Job.Ref
			if winner == "speedup" {
				want = r.Ref
			}
			if out.Finalized == nil || out.Finalized.Body.Winner == nil || *out.Finalized.Body.Winner != want || out.Blocker.AppendBlocked {
				t.Fatal("fresh retry failed to settle real winner")
			}
		})
	}
}

func TestChapterSevenReviewQuarantineSurvivesFinalityRetries(t *testing.T) {
	for _, mode := range []string{"external", "contradiction"} {
		t.Run(mode, func(t *testing.T) {
			f := newReplacementFixture(t)
			p := exposedOriginal(t, f, "review-quarantine")
			actual := p.Plan
			if mode == "external" {
				i := replacementIntent(t, p, "12", "2", true)
				native, _ := i.Native()
				params := p.Plan.Parameters()
				params.GasLimit, params.MaxFeePerGas, params.MaxPriorityFeePerGas = i.Fees().MaxGasLimit, i.Fees().MaxFeePerGas, i.Fees().MaxPriorityFeePerGas
				var err error
				actual, err = f.q.h.f.deps.Native.Canonicalize(context.Background(), evm.NativeTransferPreparation{Intent: native, Source: f.q.h.f.source, Capabilities: f.q.h.f.deps.Capabilities, Parameters: params})
				checkError(t, err, nil)
			}
			s, rpc := reconService(t, f.q, actual, "success")
			_, err := s.Reconcile(context.Background(), f.q.lease, p.Job.Ref)
			checkError(t, err, nil)
			reason := "EXTERNAL_EXECUTION_UNACCOUNTED"
			if mode == "contradiction" {
				rpc.mode = "reorg"
				out, err := s.Reconcile(context.Background(), f.q.lease, p.Job.Ref)
				checkError(t, err, nil)
				if !out.Blocker.AppendBlocked {
					t.Fatal("finality contradiction did not isolate address")
				}
				rpc.mode = "success"
				reason = "FINALITY_CONTRADICTION"
			}
			for i := 0; i < 2; i++ {
				out, err := s.Reconcile(context.Background(), f.q.lease, p.Job.Ref)
				checkError(t, err, nil)
				if out.Finalized == nil || !out.Blocker.AppendBlocked || out.Blocker.Phase != "RECOVERY_REQUIRED" || out.Blocker.Reason != reason || out.Blocker.Action != "owner-review-required" {
					t.Fatal("reconcile retry hid persistent quarantine", out.Blocker)
				}
			}
			status, err := s.Status(context.Background(), p.Job.Ref)
			checkError(t, err, nil)
			if !status.AppendBlocked || status.Reason != reason {
				t.Fatal("Status and Reconcile disagree on recovery")
			}
		})
	}
}

func TestChapterSevenReviewLateObservationCannotOverwriteFinality(t *testing.T) {
	f := newReplacementFixture(t)
	p := exposedOriginal(t, f, "review-late-observation")
	finalizer, _ := reconService(t, f.q, p.Plan, "success")
	observer, _ := reconService(t, f.q, p.Plan, "confirming", func(base evmports.ChainEvidenceVerifier) evmports.ChainEvidenceVerifier {
		return &beforeReviewEvidence{base: base, before: func() {
			out, err := finalizer.Reconcile(context.Background(), f.q.lease, p.Job.Ref)
			checkError(t, err, nil)
			if out.Finalized == nil {
				t.Fatal("concurrent finality was not committed")
			}
		}}
	})
	out, err := observer.Reconcile(context.Background(), f.q.lease, p.Job.Ref)
	checkError(t, err, core.ErrVersionConflict)
	if !reflect.DeepEqual(out, recon.Outcome{}) {
		t.Fatal("late nonfinal observation published after finality")
	}
	var count int
	checkError(t, f.q.h.f.s.db.QueryRow("SELECT count(*) FROM chain_observation_snapshots").Scan(&count), nil)
	if count != 0 {
		t.Fatal("late observation overwrote a consumed nonce")
	}
}

func TestChapterSevenReviewConflictingLegacyFinalityRequiresReview(t *testing.T) {
	for _, mode := range []string{"receipt", "winner"} {
		t.Run(mode, func(t *testing.T) {
			f := newReplacementFixture(t)
			p := exposedOriginal(t, f, "review-legacy")
			actual := p.Plan
			if mode == "winner" {
				r := exposedVariant(t, f, f.prepare(t, p, replacement.Speedup, nil, false, "review-legacy-speedup", "12", "2"), "review-legacy-speedup")
				actual = r.Plan
			}
			legacy, _ := quotaSettlementService(t, f.q, p.Plan, "success")
			_, err := legacy.Settle(context.Background(), f.q.lease, p.Job.Ref)
			checkError(t, err, nil)
			before := replacementCounts(t, f.q.h.f.s)
			rpcMode := "success"
			if mode == "receipt" {
				rpcMode = "revert"
			}
			s, _ := reconService(t, f.q, actual, rpcMode)
			out, err := s.Reconcile(context.Background(), f.q.lease, p.Job.Ref)
			checkError(t, err, nil)
			if out.Finalized != nil || !out.Blocker.AppendBlocked || out.Blocker.Reason != "FINALITY_CONTRADICTION" {
				t.Fatal("conflicting accepted finality allowed continued execution")
			}
			if !reflect.DeepEqual(before, replacementCounts(t, f.q.h.f.s)) {
				t.Fatal("contradictory finality rewrote settled or executable risk")
			}
			status, err := s.Status(context.Background(), p.Job.Ref)
			checkError(t, err, nil)
			if !status.AppendBlocked || status.Reason != "FINALITY_CONTRADICTION" {
				t.Fatal("contradiction was not persisted")
			}
		})
	}
}
