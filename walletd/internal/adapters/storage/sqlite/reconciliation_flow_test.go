//go:build linux || darwin

package sqlite

import (
	"context"
	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	chainadapter "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/chain/evm"
	app "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/reconciliation"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	quota "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/replacement"
	signing "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/signing"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	evmports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/evm"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"reflect"
	"testing"
	"time"
)

func reconService(t *testing.T, q *quotaFixture, actual evm.TransactionPlan, mode string, wrap ...func(evmports.ChainEvidenceVerifier) evmports.ChainEvidenceVerifier) (*app.Service, *quotaFinalityRPC) {
	t.Helper()
	rpc := &quotaFinalityRPC{plan: actual, mode: mode}
	settings := evm.RPCSettings{Selection: actual.Header().Binding.Selection, Endpoint: "https://rpc.example.invalid", RequestTimeout: time.Second, QueryTimeout: 5 * time.Second, MaxResponseBytes: 1 << 20, MaxScanBlocks: 32, MaxBlockTransactions: 128, Finality: evm.FinalityConfirmations, Confirmations: 3}
	verifier, e := chainadapter.NewEvidenceVerifier(rpc, settings)
	checkError(t, e, nil)
	var evidence evmports.ChainEvidenceVerifier = verifier
	if len(wrap) > 0 {
		evidence = wrap[0](evidence)
	}
	c, e := canonical.NewReconciliationCodec()
	checkError(t, e, nil)
	s, e := app.New(app.Dependencies{Store: q.h.f.s, Reader: rpc, Verifier: evidence, Codec: c, Audit: q.d.Audit, AuditRuntime: q.keys, Journal: q.d.Journal, JournalRuntime: q.keys, Destinations: q.d.Destinations, Now: q.d.Now})
	checkError(t, e, nil)
	return s, rpc
}
func exposedVariant(t *testing.T, f *replacementFixture, r model.Record, id string) model.Record {
	t.Helper()
	r = f.confirm(t, r, id+"-confirm")
	_, e := f.s.Reserve(context.Background(), f.q.lease, r.Ref)
	checkError(t, e, nil)
	state, e := f.s.Resolve(context.Background(), signing.SigningReference{Wallet: r.Ref.Wallet, RequestID: r.Ref.RequestID})
	checkError(t, e, nil)
	gate, e := f.s.LocalHDGate(f.q.lease, f.q.keys.j)
	checkError(t, e, nil)
	_, e = gate.Commit(context.Background(), state, id+"-attempt")
	checkError(t, e, nil)
	r.State = model.Exposed
	r.Version = 5
	return r
}
func TestReconcileOriginalFinalityPermanentlyConsumesNonce(t *testing.T) {
	for _, mode := range []string{"success", "revert"} {
		t.Run(mode, func(t *testing.T) {
			f := newReplacementFixture(t)
			p := exposedOriginal(t, f, "final-original")
			s, _ := reconService(t, f.q, p.Plan, mode)
			out, e := s.Reconcile(context.Background(), f.q.lease, p.Job.Ref)
			checkError(t, e, nil)
			if out.Finalized == nil || out.Finalized.Body.Winner == nil || *out.Finalized.Body.Winner != p.Job.Ref {
				t.Fatal("no original winner")
			}
			checkError(t, f.q.h.f.s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
				lease, e := tx.Nonces().Get(tx.Context(), evm.NonceLeaseRef{Wallet: p.Job.Ref.Wallet, RequestID: p.Job.Ref.RequestID})
				if e != nil {
					return e
				}
				slot, e := tx.Nonces().Slot(tx.Context(), lease.Account, lease.Nonce)
				if e != nil {
					return e
				}
				if slot.State != evm.NonceFinalized {
					t.Fatal("nonce not final")
				}
				cursor, e := tx.Nonces().Cursor(tx.Context(), lease.Account)
				if e != nil {
					return e
				}
				if cursor.Outstanding != 0 || cursor.Next != 8 {
					t.Fatal("bad capacity/high-water")
				}
				entry, e := tx.Quota().Get(tx.Context(), p.Job.Ref)
				if e != nil {
					return e
				}
				if entry.State != quota.Settled || entry.Settlement.Superseded || entry.Settlement.Success != (mode == "success") {
					t.Fatal("bad booked result")
				}
				return tx.Quota().Verify(tx.Context(), p.Job.Ref)
			}), nil)
			again, e := s.Reconcile(context.Background(), f.q.lease, p.Job.Ref)
			checkError(t, e, nil)
			if again.Finalized.Hash != out.Finalized.Hash {
				t.Fatal("duplicate Finality")
			}
			f.q.h.f.rpc.confirmed = 8
			f.q.h.f.rpc.pending = 8
			next := f.q.h.confirmed(t, evm.NativeTransfer, "after-final")
			nonce, _ := next.Plan.Parameters().Nonce.Uint64()
			if nonce != 8 {
				t.Fatal("reused consumed nonce")
			}
		})
	}
}
func TestReconcileCancelAndSpeedupSettleAllExecutableVariants(t *testing.T) {
	for _, winnerKind := range []string{"original", "speedup", "cancel"} {
		t.Run(winnerKind, func(t *testing.T) {
			f := newReplacementFixture(t)
			p := exposedOriginal(t, f, "group-original")
			speed := exposedVariant(t, f, f.prepare(t, p, model.Speedup, nil, false, "group-speedup", "12", "2"), "group-speedup")
			grant := f.grant(t, p, model.Cancel, false, "group-cancel-grant")
			cancel := exposedVariant(t, f, f.prepare(t, p, model.Cancel, &grant, true, "group-cancel", "14", "3"), "group-cancel")
			actual := p.Plan
			winner := p.Job.Ref
			if winnerKind == "speedup" {
				actual = speed.Plan
				winner = speed.Ref
			}
			if winnerKind == "cancel" {
				actual = cancel.Plan
				winner = cancel.Ref
			}
			s, _ := reconService(t, f.q, actual, "success")
			out, e := s.Reconcile(context.Background(), f.q.lease, p.Job.Ref)
			checkError(t, e, nil)
			if out.Finalized == nil || out.Finalized.Body.Winner == nil || *out.Finalized.Body.Winner != winner {
				t.Fatal("wrong actual winner")
			}
			checkError(t, f.q.h.f.s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
				for _, ref := range []job.JobRef{p.Job.Ref, speed.Ref, cancel.Ref} {
					entry, e := tx.Quota().Get(tx.Context(), ref)
					if e != nil {
						return e
					}
					if entry.State != quota.Settled || entry.Settlement.Superseded != (ref != winner) {
						t.Fatal("old executable risk not settled correctly")
					}
					if ref != winner && !entry.Settlement.ActualGas.IsZero() {
						t.Fatal("loser charged gas")
					}
					if e = tx.Quota().Verify(tx.Context(), ref); e != nil {
						return e
					}
				}
				return nil
			}), nil)
		})
	}
}
func TestReconcileNonfinalAndReorgNeverReleaseRisk(t *testing.T) {
	f := newReplacementFixture(t)
	p := exposedOriginal(t, f, "nonfinal")
	before := replacementCounts(t, f.q.h.f.s)
	s, rpc := reconService(t, f.q, p.Plan, "confirming")
	out, e := s.Reconcile(context.Background(), f.q.lease, p.Job.Ref)
	checkError(t, e, nil)
	if out.Observation == nil || out.Finalized != nil {
		t.Fatal("confirming treated final")
	}
	rpc.mode = "reorg"
	out, e = s.Reconcile(context.Background(), f.q.lease, p.Job.Ref)
	checkError(t, e, nil)
	if out.Finalized != nil || out.Observation == nil || out.Observation.State != evm.EvidenceUnknown {
		t.Fatal("reorg released")
	}
	if !reflect.DeepEqual(before, replacementCounts(t, f.q.h.f.s)) {
		t.Fatal("observations modified risk")
	}
	rpc.mode = "success"
	out, e = s.Reconcile(context.Background(), f.q.lease, p.Job.Ref)
	checkError(t, e, nil)
	if out.Finalized == nil {
		t.Fatal("did not recover from observation")
	}
	rpc.mode = "reorg"
	out, e = s.Reconcile(context.Background(), f.q.lease, p.Job.Ref)
	checkError(t, e, nil)
	if !out.Blocker.AppendBlocked || out.Blocker.Reason != "FINALITY_CONTRADICTION" {
		t.Fatal("deep reorg not quarantined")
	}
}
func TestReconcileExternalExecutionQuarantinesWithoutZeroingRisk(t *testing.T) {
	f := newReplacementFixture(t)
	p := exposedOriginal(t, f, "external")
	intent := replacementIntent(t, p, "12", "2", true)
	native, _ := intent.Native()
	source := f.q.h.f.source
	params := p.Plan.Parameters()
	params.GasLimit = intent.Fees().MaxGasLimit
	params.MaxFeePerGas = intent.Fees().MaxFeePerGas
	params.MaxPriorityFeePerGas = intent.Fees().MaxPriorityFeePerGas
	actual, e := f.q.h.f.deps.Native.Canonicalize(context.Background(), evm.NativeTransferPreparation{Intent: native, Source: source, Capabilities: f.q.h.f.deps.Capabilities, Parameters: params})
	checkError(t, e, nil)
	s, _ := reconService(t, f.q, actual, "success")
	out, e := s.Reconcile(context.Background(), f.q.lease, p.Job.Ref)
	checkError(t, e, nil)
	if out.Finalized == nil || out.Finalized.Body.Winner != nil || out.Blocker.Reason != "EXTERNAL_EXECUTION_UNACCOUNTED" {
		t.Fatal("external execution fabricated a managed winner")
	}
	checkError(t, f.q.h.f.s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
		entry, e := tx.Quota().Get(tx.Context(), p.Job.Ref)
		if e != nil {
			return e
		}
		if entry.State != quota.Exposed {
			t.Fatal("external unknown spend zeroed")
		}
		return nil
	}), nil)
}

func TestReconcileUnsignedVariantIsInvalidatedByFinalizedNonce(t *testing.T) {
	f := newReplacementFixture(t)
	p := exposedOriginal(t, f, "unsigned-root")
	r := f.prepare(t, p, model.Speedup, nil, false, "unsigned-variant", "12", "2")
	r = f.confirm(t, r, "unsigned-confirm")
	_, e := f.s.Reserve(context.Background(), f.q.lease, r.Ref)
	checkError(t, e, nil)
	s, _ := reconService(t, f.q, p.Plan, "success")
	_, e = s.Reconcile(context.Background(), f.q.lease, p.Job.Ref)
	checkError(t, e, nil)
	checkError(t, f.q.h.f.s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
		entry, e := tx.Quota().Get(tx.Context(), r.Ref)
		if e != nil {
			return e
		}
		if entry.State != quota.Released {
			t.Fatal("unsigned reservation not released")
		}
		return tx.Quota().Verify(tx.Context(), r.Ref)
	}), nil)
	_, e = f.s.Resolve(context.Background(), signing.SigningReference{Wallet: r.Ref.Wallet, RequestID: r.Ref.RequestID})
	if e == nil {
		t.Fatal("superseded Plan still signable")
	}
}
func TestReconcileFillerConsumesHoleAndPreservesHigherTask(t *testing.T) {
	f := newReplacementFixture(t)
	a := f.q.h.confirmed(t, evm.NativeTransfer, "fill-final-hole")
	higher := f.q.h.confirmed(t, evm.NativeTransfer, "fill-final-higher")
	a.Job.Version = 3
	_, e := f.q.service.Abort(context.Background(), f.q.lease, abortService(t, f.q.h.f, nil), abortRequest(t, f.q.h.f, a, evm.AbortCancel, "free-final-hole"))
	checkError(t, e, nil)
	grant := f.grant(t, a, model.Fill, false, "final-fill-grant")
	r := exposedVariant(t, f, f.prepare(t, a, model.Fill, &grant, true, "final-filler", "12", "2"), "final-filler")
	s, _ := reconService(t, f.q, r.Plan, "success")
	out, e := s.Reconcile(context.Background(), f.q.lease, r.Ref)
	checkError(t, e, nil)
	if out.Finalized == nil || out.Finalized.Body.Winner == nil || *out.Finalized.Body.Winner != r.Ref {
		t.Fatal("filler not finalized")
	}
	checkError(t, f.q.h.f.s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
		slot, e := tx.Nonces().Slot(tx.Context(), r.Slot.Account, r.Plan.Parameters().Nonce)
		if e != nil {
			return e
		}
		if slot.State != evm.NonceFinalized || slot.Generation != r.Slot.Generation {
			t.Fatal("hole not consumed")
		}
		cursor, e := tx.Nonces().Cursor(tx.Context(), r.Slot.Account)
		if e != nil {
			return e
		}
		if cursor.Outstanding != 1 || cursor.Next != 9 {
			t.Fatal("higher task damaged")
		}
		j, e := tx.Transactions().GetJob(tx.Context(), higher.Job.Ref)
		if e != nil {
			return e
		}
		if j.State != job.AgentConfirmed {
			t.Fatal("higher task progressed implicitly")
		}
		return tx.Quota().Verify(tx.Context(), r.Ref)
	}), nil)
}

func TestReconcileAfterLegacySettlementAndRestart(t *testing.T) {
	f := newReplacementFixture(t)
	p := exposedOriginal(t, f, "legacy-settled")
	legacy, _ := quotaSettlementService(t, f.q, p.Plan, "success")
	_, e := legacy.Settle(context.Background(), f.q.lease, p.Job.Ref)
	checkError(t, e, nil)
	s, _ := reconService(t, f.q, p.Plan, "success")
	out, e := s.Reconcile(context.Background(), f.q.lease, p.Job.Ref)
	checkError(t, e, nil)
	if out.Finalized == nil {
		t.Fatal("legacy settlement did not consume nonce")
	}
	checkError(t, f.q.h.f.s.Close(context.Background()), nil)
	f.q.h.f.s = openStore(t, f.q.h.f.opts)
	s, _ = reconService(t, f.q, p.Plan, "success")
	restored, e := s.Reconcile(context.Background(), f.q.lease, p.Job.Ref)
	checkError(t, e, nil)
	if restored.Finalized.Hash != out.Finalized.Hash {
		t.Fatal("restart changed finality")
	}
	checkError(t, f.q.h.f.s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error { return tx.Quota().Verify(tx.Context(), p.Job.Ref) }), nil)
}
