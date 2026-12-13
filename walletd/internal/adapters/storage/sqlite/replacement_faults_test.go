//go:build linux || darwin

package sqlite

import (
	"context"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	quota "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/replacement"
	signing "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/signing"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"reflect"
	"testing"
)

func exposedOriginal(t *testing.T, f *replacementFixture, id string) evm.PreparedRecord {
	t.Helper()
	p, state := reservedQuota(t, f.q, id)
	g, e := f.q.service.LocalHDGate(f.q.lease)
	checkError(t, e, nil)
	_, e = g.Commit(context.Background(), state, id+"-attempt")
	checkError(t, e, nil)
	return p
}
func replacementCounts(t *testing.T, s *Store) map[string]int {
	out := quotaCounts(t, s)
	for _, table := range []string{"nonce_allocations", "nonce_slots", "replacement_records", "replacement_certificates", "quota_variant_entries", "replacement_abort_records", "replacement_nonce_releases", "nonce_repair_grants"} {
		var n int
		checkError(t, s.db.QueryRow("SELECT count(*) FROM "+table).Scan(&n), nil)
		out[table] = n
	}
	return out
}
func TestReplacementGateEachWriteFaultRollsBack(t *testing.T) {
	for _, table := range []string{"quota_heads", "quota_variant_entries", "replacement_records", "replacement_certificates", "signed_audit_events", "event_outbox", "critical_journal_heads", "signed_critical_records"} {
		t.Run(table, func(t *testing.T) {
			f := newReplacementFixture(t)
			p := exposedOriginal(t, f, "fault-original")
			r := f.prepare(t, p, model.Speedup, nil, false, "fault-speedup", "12", "2")
			r = f.confirm(t, r, "fault-confirm")
			_, e := f.s.Reserve(context.Background(), f.q.lease, r.Ref)
			checkError(t, e, nil)
			state, e := f.s.Resolve(context.Background(), signing.SigningReference{Wallet: r.Ref.Wallet, RequestID: r.Ref.RequestID})
			checkError(t, e, nil)
			before := replacementCounts(t, f.q.h.f.s)
			event := "INSERT"
			if table == "quota_heads" || table == "quota_variant_entries" || table == "replacement_records" || table == "critical_journal_heads" {
				event = "UPDATE"
			}
			_, e = f.q.h.f.s.db.Exec("CREATE TRIGGER fail_variant_gate BEFORE " + event + " ON " + table + " BEGIN SELECT RAISE(ABORT,'test'); END")
			checkError(t, e, nil)
			gate, e := f.s.LocalHDGate(f.q.lease, f.q.keys.j)
			checkError(t, e, nil)
			out, e := gate.Commit(context.Background(), state, "failed-variant-attempt")
			if e == nil || !reflect.DeepEqual(out, signing.SignatureGateCommit{}) {
				t.Fatal("partial Gate permitted execution")
			}
			if !reflect.DeepEqual(before, replacementCounts(t, f.q.h.f.s)) {
				t.Fatal("partial Gate committed")
			}
			checkError(t, f.q.h.f.s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
				current, e := tx.Replacements().Get(tx.Context(), r.Ref)
				if e == nil && current.State != model.Authorized {
					t.Fatal("state escaped rollback")
				}
				return e
			}), nil)
		})
	}
}
func TestReplacementGateCommitUnknownNeverPermitsResigning(t *testing.T) {
	for _, mode := range []string{"commit", "rollback"} {
		t.Run(mode, func(t *testing.T) {
			f := newReplacementFixture(t)
			p := exposedOriginal(t, f, "unknown-original")
			r := f.prepare(t, p, model.Speedup, nil, false, "unknown-speedup", "12", "2")
			r = f.confirm(t, r, "unknown-confirm")
			_, e := f.s.Reserve(context.Background(), f.q.lease, r.Ref)
			checkError(t, e, nil)
			state, e := f.s.Resolve(context.Background(), signing.SigningReference{Wallet: r.Ref.Wallet, RequestID: r.Ref.RequestID})
			checkError(t, e, nil)
			gate, e := f.s.LocalHDGate(f.q.lease, f.q.keys.j)
			checkError(t, e, nil)
			native := f.q.h.f.s.connector.native
			f.q.h.f.s.db.SetMaxIdleConns(0)
			if mode == "commit" {
				f.q.h.f.s.connector.native = commitAckDriver{native}
			} else {
				f.q.h.f.s.connector.native = beforeCommitFailureDriver{native}
			}
			out, e := gate.Commit(context.Background(), state, "uncertain-variant-attempt")
			checkError(t, e, core.ErrCommitUnknown)
			if !reflect.DeepEqual(out, signing.SignatureGateCommit{}) {
				t.Fatal("uncertain permission")
			}
			f.q.h.f.s.connector.native = native
			e = f.q.h.f.s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
				_, e := tx.Replacements().Certificate(tx.Context(), r.Ref, "EXPOSURE")
				return e
			})
			if mode == "commit" {
				checkError(t, e, nil)
				_, e = gate.Commit(context.Background(), state, "uncertain-variant-attempt")
				checkError(t, e, core.ErrSigningUncertain)
			} else {
				checkError(t, e, core.ErrNotFound)
			}
		})
	}
}
func TestReplacementRetainedRisksPreventOrdinaryQuotaBypass(t *testing.T) {
	f := newReplacementFixture(t)
	p := exposedOriginal(t, f, "occupied-original")
	fields := f.q.h.next(t)
	fields.Rules.EVM[0].NativeValue.PerTransaction = quotaNumber("150")
	fields.Rules.EVM[0].NativeValue.PerWindow = quotaNumber("150")
	f.q.h.activate(t, fields)
	r := f.prepare(t, p, model.Speedup, nil, false, "too-much-risk", "12", "2")
	r = f.confirm(t, r, "too-much-confirm")
	_, e := f.s.Reserve(context.Background(), f.q.lease, r.Ref)
	checkError(t, e, quota.Insufficient)
}
