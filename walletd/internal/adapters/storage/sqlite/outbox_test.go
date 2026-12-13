//go:build linux || darwin

package sqlite

import (
	"context"
	"crypto/ed25519"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/outbox"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"testing"
	"time"
)

func TestOutboxAtomicDeliveryRetryAndGenerationFence(t *testing.T) {
	a := newAuditFixture(t)
	a.append(t, "event")
	ctx := context.Background()
	now := time.Now().UTC()
	d := model.Destination{ID: "cli", Kind: model.CLI}
	var first model.Item
	checkError(t, a.f.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		return tx.Outbox().Enqueue(tx.Context(), a.chain, "event", []model.Destination{d}, now)
	}), nil)
	checkError(t, a.f.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		items, e := tx.Outbox().ClaimBatch(tx.Context(), a.chain, "worker-1", now, now.Add(time.Minute), 10)
		if e != nil {
			return e
		}
		if len(items) != 1 {
			t.Fatal("missing claim")
		}
		first = items[0]
		return nil
	}), nil)
	checkError(t, a.f.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		items, e := tx.Outbox().ClaimBatch(tx.Context(), a.chain, "worker-2", now, now.Add(time.Minute), 10)
		if e == nil && len(items) != 0 {
			t.Fatal("double claim")
		}
		return e
	}), nil)
	later := now.Add(time.Minute)
	var second model.Item
	checkError(t, a.f.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		items, e := tx.Outbox().ClaimBatch(tx.Context(), a.chain, "worker-2", later, later.Add(time.Minute), 10)
		if e != nil {
			return e
		}
		if len(items) != 1 || items[0].Generation != 2 {
			t.Fatal("expired lease not fenced")
		}
		second = items[0]
		return nil
	}), nil)
	checkError(t, a.f.s.WithinTransaction(ctx, func(tx storage.TxPorts) error { return tx.Outbox().MarkDelivered(tx.Context(), first.Claim(), later) }), core.ErrVersionConflict)
	retryAt := later.Add(10 * time.Second)
	checkError(t, a.f.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		return tx.Outbox().MarkRetry(tx.Context(), second.Claim(), later, retryAt, model.TemporaryFailure)
	}), nil)
	checkError(t, a.f.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		return tx.Outbox().MarkRetry(tx.Context(), second.Claim(), later, retryAt, model.TemporaryFailure)
	}), nil)
	checkError(t, a.f.s.Close(ctx), nil)
	a.f.s = openStore(t, a.f.opts)
	checkError(t, a.f.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		items, e := tx.Outbox().ClaimBatch(tx.Context(), a.chain, "worker-3", later, later.Add(time.Minute), 10)
		if e == nil && len(items) != 0 {
			t.Fatal("early retry")
		}
		return e
	}), nil)
	checkError(t, a.f.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		items, e := tx.Outbox().ClaimBatch(tx.Context(), a.chain, "worker-3", retryAt, retryAt.Add(time.Minute), 10)
		if e != nil {
			return e
		}
		if len(items) != 1 || items[0].Generation != 3 {
			t.Fatal("retry lost")
		}
		return tx.Outbox().MarkDelivered(tx.Context(), items[0].Claim(), retryAt)
	}), nil)
	checkError(t, a.f.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		if e := tx.Outbox().Enqueue(tx.Context(), a.chain, "event", []model.Destination{d}, retryAt); e != nil {
			return e
		}
		item, e := tx.Outbox().Get(tx.Context(), model.Ref{Chain: a.chain, EventID: "event", Destination: d})
		if e == nil && item.State != model.Delivered {
			t.Fatal("enqueue resurrected delivered notification")
		}
		return e
	}), nil)
}
func TestOutboxAuditBusinessAndEnqueueRollbackTogether(t *testing.T) {
	for _, mode := range []string{"rollback", "outbox-write", "missing-event"} {
		t.Run(mode, func(t *testing.T) {
			a := newAuditFixture(t)
			ctx := context.Background()
			d := []model.Destination{{ID: "webhook-config", Kind: model.Webhook}, {ID: "mirror-config", Kind: model.Mirror}}
			if mode == "outbox-write" {
				_, e := a.f.s.db.Exec("CREATE TRIGGER fail_outbox BEFORE INSERT ON event_outbox WHEN NEW.destination='mirror-config' BEGIN SELECT RAISE(ABORT,'injected'); END")
				checkError(t, e, nil)
			}
			e := a.f.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
				if mode != "missing-event" {
					h, e := tx.Audits().Head(tx.Context(), a.chain)
					if e != nil {
						return e
					}
					_, e = tx.Audits().Append(tx.Context(), h, a.event(t, "atomic", h))
					if e != nil {
						return e
					}
				}
				e := tx.Outbox().Enqueue(tx.Context(), a.chain, "atomic", d, time.Now().UTC())
				if mode == "outbox-write" {
					return nil
				}
				if e != nil {
					return e
				}
				return core.ErrInvalidArgument
			})
			if e == nil {
				t.Fatal("partial enqueue committed")
			}
			var count int
			checkError(t, a.f.s.db.QueryRow("SELECT count(*) FROM event_outbox").Scan(&count), nil)
			if count != 0 {
				t.Fatal("partial items")
			}
			checkError(t, a.f.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
				h, e := tx.Audits().Head(tx.Context(), a.chain)
				if e == nil && h.Sequence != 0 {
					t.Fatal("audit escaped enqueue rollback")
				}
				return e
			}), nil)
		})
	}
}
func TestOutboxCommitUnknownDoesNotDuplicateEnqueue(t *testing.T) {
	a := newAuditFixture(t)
	a.append(t, "event")
	ctx := context.Background()
	d := []model.Destination{{ID: "cli", Kind: model.CLI}}
	now := time.Now().UTC()
	native := a.f.s.connector.native
	a.f.s.db.SetMaxIdleConns(0)
	a.f.s.connector.native = commitAckDriver{native}
	e := a.f.s.WithinTransaction(ctx, func(tx storage.TxPorts) error { return tx.Outbox().Enqueue(tx.Context(), a.chain, "event", d, now) })
	checkError(t, e, core.ErrCommitUnknown)
	a.f.s.connector.native = native
	checkError(t, a.f.s.WithinTransaction(ctx, func(tx storage.TxPorts) error { return tx.Outbox().Enqueue(tx.Context(), a.chain, "event", d, now) }), nil)
	var count int
	checkError(t, a.f.s.db.QueryRow("SELECT count(*) FROM event_outbox").Scan(&count), nil)
	if count != 1 {
		t.Fatal("duplicate outbox item")
	}
}

func TestDeliveredInboxDeduplicatesAndRejectsChangedFacts(t *testing.T) {
	a := newAuditFixture(t)
	event := a.append(t, "original")
	ctx := context.Background()
	d := model.Destination{ID: "local-events", Kind: model.CLI}
	key := identity.IdentityPublicKey(a.key.Public().(ed25519.PublicKey))
	env := model.Envelope{Signed: event, AuditKey: key}
	accept := func(v model.Envelope) error {
		return a.f.s.WithinTransaction(ctx, func(tx storage.TxPorts) error { return tx.Outbox().Accept(tx.Context(), a.chain.Wallet, d, v) })
	}
	checkError(t, accept(env), nil)
	checkError(t, accept(env), nil)
	changed := env
	changed.Signed.Event.Fact.StateHash[1] ^= 1
	digest, e := a.codec.HashAudit(changed.Signed.Event)
	checkError(t, e, nil)
	copy(changed.Signed.Signature[:], ed25519.Sign(a.key, digest[:]))
	checkError(t, accept(changed), core.ErrIdempotencyConflict)
	if e = a.f.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		rows, e := tx.Outbox().ReceivedPage(tx.Context(), a.chain.Wallet, 0, 1)
		if e != nil {
			return e
		}
		if len(rows) != 1 || rows[0].Destination != d.ID {
			t.Fatal(rows)
		}
		next, e := tx.Outbox().ReceivedPage(tx.Context(), a.chain.Wallet, rows[0].ID, 1)
		if e == nil && len(next) != 0 {
			t.Fatal("duplicate delivery", next)
		}
		return e
	}); e != nil {
		t.Fatal(e)
	}
	var count int
	if e = a.f.s.db.QueryRow("SELECT count(*) FROM event_inbox").Scan(&count); e != nil || count != 1 {
		t.Fatal(count, e)
	}
}
