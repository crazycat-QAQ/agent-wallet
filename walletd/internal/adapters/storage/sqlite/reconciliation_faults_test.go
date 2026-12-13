//go:build linux || darwin

package sqlite

import (
	"context"
	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	chainadapter "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/chain/evm"
	app "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/reconciliation"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/reconciliation"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"reflect"
	"testing"
	"time"
)

func TestReconcileEveryFinalityWriteFaultRollsBack(t *testing.T) {
	for _, table := range []string{"quota_heads", "quota_entries", "nonce_finalizations", "nonce_group_resolutions", "nonce_slots", "nonce_accounts_v2", "signed_audit_events", "event_outbox", "signed_critical_records"} {
		t.Run(table, func(t *testing.T) {
			f := newReplacementFixture(t)
			p := exposedOriginal(t, f, "finality-fault")
			s, _ := reconService(t, f.q, p.Plan, "success")
			before := replacementCounts(t, f.q.h.f.s)
			event := "INSERT"
			if table == "quota_heads" || table == "quota_entries" || table == "nonce_slots" || table == "nonce_accounts_v2" {
				event = "UPDATE"
			}
			_, e := f.q.h.f.s.db.Exec("CREATE TRIGGER fail_finality BEFORE " + event + " ON " + table + " BEGIN SELECT RAISE(ABORT,'test'); END")
			checkError(t, e, nil)
			out, e := s.Reconcile(context.Background(), f.q.lease, p.Job.Ref)
			if e == nil || !reflect.DeepEqual(out, model.Outcome{}) {
				t.Fatal("partial finality returned")
			}
			if !reflect.DeepEqual(before, replacementCounts(t, f.q.h.f.s)) {
				t.Fatal("partial finality committed")
			}
			var count int
			checkError(t, f.q.h.f.s.db.QueryRow("SELECT count(*) FROM nonce_finalizations").Scan(&count), nil)
			if count != 0 {
				t.Fatal("marker committed separately")
			}
		})
	}
}
func TestReconcileCommitUnknownRecoversOriginalMarker(t *testing.T) {
	for _, mode := range []string{"commit", "rollback"} {
		t.Run(mode, func(t *testing.T) {
			f := newReplacementFixture(t)
			p := exposedOriginal(t, f, "finality-unknown")
			rpc := &quotaFinalityRPC{plan: p.Plan, mode: "success"}
			v, e := chainadapter.NewEvidenceVerifier(rpc, evm.RPCSettings{Selection: p.Plan.Header().Binding.Selection, Endpoint: "https://rpc.example.invalid", RequestTimeout: time.Second, QueryTimeout: 5 * time.Second, MaxResponseBytes: 1 << 20, MaxScanBlocks: 32, MaxBlockTransactions: 128, Finality: evm.FinalityConfirmations, Confirmations: 3})
			checkError(t, e, nil)
			codec, e := canonical.NewReconciliationCodec()
			checkError(t, e, nil)
			native := f.q.h.f.s.connector.native
			f.q.h.f.s.db.SetMaxIdleConns(0)
			wrapper := armingFinality{base: v, arm: func() {
				if mode == "commit" {
					f.q.h.f.s.connector.native = commitAckDriver{native}
				} else {
					f.q.h.f.s.connector.native = beforeCommitFailureDriver{native}
				}
			}}
			s, e := app.New(app.Dependencies{Store: f.q.h.f.s, Reader: rpc, Verifier: wrapper, Codec: codec, Audit: f.q.d.Audit, AuditRuntime: f.q.keys, Journal: f.q.d.Journal, JournalRuntime: f.q.keys, Destinations: f.q.d.Destinations, Now: f.q.d.Now})
			checkError(t, e, nil)
			out, e := s.Reconcile(context.Background(), f.q.lease, p.Job.Ref)
			checkError(t, e, core.ErrCommitUnknown)
			if !reflect.DeepEqual(out, model.Outcome{}) {
				t.Fatal("uncertain finality published")
			}
			f.q.h.f.s.connector.native = native
			var marker model.FinalizedRecord
			e = f.q.h.f.s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
				lease, e := tx.Nonces().Get(tx.Context(), evm.NonceLeaseRef{Wallet: p.Job.Ref.Wallet, RequestID: p.Job.Ref.RequestID})
				if e != nil {
					return e
				}
				marker, e = tx.Reconciliation().Finalized(tx.Context(), lease.Account, lease.Nonce)
				return e
			})
			if mode == "commit" {
				checkError(t, e, nil)
				if marker.Hash == [32]byte{} {
					t.Fatal("missing committed marker")
				}
			} else {
				checkError(t, e, core.ErrNotFound)
			}
		})
	}
}
func TestNonceBlockerShowsSafeHoleAndStaleQueue(t *testing.T) {
	f := newReplacementFixture(t)
	a := f.q.h.confirmed(t, evm.NativeTransfer, "block-a")
	_ = f.q.h.confirmed(t, evm.NativeTransfer, "block-b")
	a.Job.Version = 3
	_, e := f.q.service.Abort(context.Background(), f.q.lease, abortService(t, f.q.h.f, nil), abortRequest(t, f.q.h.f, a, evm.AbortCancel, "block-free-a"))
	checkError(t, e, nil)
	checkError(t, f.q.h.f.s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
		lease, e := tx.Nonces().Get(tx.Context(), evm.NonceLeaseRef{Wallet: a.Job.Ref.Wallet, RequestID: a.Job.Ref.RequestID})
		if e != nil {
			return e
		}
		info, e := tx.Reconciliation().Blocker(tx.Context(), lease.Account, 7, 7, time.Now().UTC())
		if e != nil {
			return e
		}
		if info.Phase != "SAFE_HOLE" || !info.AppendBlocked {
			t.Fatal("hole not visible")
		}
		selected, e := tx.Nonces().Select(tx.Context(), lease.Account, 7, 7)
		if e != nil {
			return e
		}
		nonce, _ := selected.Nonce.Uint64()
		if !selected.Reuse || nonce != 7 {
			t.Fatal("hole cannot be selected")
		}
		return nil
	}), nil)
	g := newReplacementFixture(t)
	p := g.q.h.confirmed(t, evm.NativeTransfer, "stale-held")
	checkError(t, g.q.h.f.s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
		lease, e := tx.Nonces().Get(tx.Context(), evm.NonceLeaseRef{Wallet: p.Job.Ref.Wallet, RequestID: p.Job.Ref.RequestID})
		if e != nil {
			return e
		}
		info, e := tx.Reconciliation().Blocker(tx.Context(), lease.Account, 7, 7, time.Now().Add(6*time.Minute).UTC())
		if e != nil {
			return e
		}
		if !info.AppendBlocked || info.Phase != "PRE_SIGN_HELD" || info.Action != "wait-or-explicit-cancel-expire" {
			t.Fatal("stale queue not actionable")
		}
		entry, e := tx.Transactions().GetJob(tx.Context(), p.Job.Ref)
		if e != nil {
			return e
		}
		if entry.Version != 3 {
			t.Fatal("status signed or cancelled task")
		}
		return nil
	}), nil)
}
