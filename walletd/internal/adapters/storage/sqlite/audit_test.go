//go:build linux || darwin

package sqlite

import (
	"bytes"
	"context"
	"crypto/ed25519"
	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	auditapp "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/audit"
	audit "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/audit"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"testing"
	"time"
)

type auditFixture struct {
	f       *prepareFixture
	key     ed25519.PrivateKey
	chain   audit.Chain
	codec   *canonical.AuditCodec
	service *auditapp.Service
}

func newAuditFixture(t *testing.T) *auditFixture {
	t.Helper()
	f := confirmFixture(t)
	seedAbortOwner(t, f)
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{89}, 32))
	t.Cleanup(func() { clear(key) })
	pub := identity.IdentityPublicKey(key[32:])
	id := identity.IdentityKeyID(pub)
	_, e := f.s.db.Exec("UPDATE instance_initial_identities SET audit_public_key=?,audit_key_id=?", pub[:], id[:])
	checkError(t, e, nil)
	codec, e := canonical.NewAuditCodec()
	checkError(t, e, nil)
	service, e := auditapp.New(codec, func() time.Time { return time.Now().UTC() })
	checkError(t, e, nil)
	return &auditFixture{f, key, audit.Chain{Environment: "test", Wallet: f.source.Ref.Wallet, Actor: core.RoleLocal}, codec, service}
}
func (a *auditFixture) event(t *testing.T, id string, head audit.Head) audit.SignedEvent {
	t.Helper()
	pub := identity.IdentityPublicKey(a.key[32:])
	e := audit.Event{Version: 1, Chain: a.chain, EventID: id, Sequence: head.Sequence + 1, PreviousHash: head.Hash, Fact: audit.Fact{Kind: audit.Prepared, SubjectID: "job-1", Version: 2, StateHash: [32]byte{1}}, KeyID: identity.IdentityKeyID(pub), KeyVersion: 1, CreatedAt: time.Now().UTC()}
	h, x := a.codec.HashAudit(e)
	checkError(t, x, nil)
	return audit.SignedEvent{Event: e, Signature: identity.MessageSignature(ed25519.Sign(a.key, h[:]))}
}
func (a *auditFixture) append(t *testing.T, id string) audit.SignedEvent {
	t.Helper()
	var signed audit.SignedEvent
	checkError(t, a.f.s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
		h, e := tx.Audits().Head(tx.Context(), a.chain)
		if e != nil {
			return e
		}
		signed = a.event(t, id, h)
		_, e = tx.Audits().Append(tx.Context(), h, signed)
		return e
	}), nil)
	return signed
}
func TestAuditChainAtomicIdempotentRestartAndTrustedAnchor(t *testing.T) {
	a := newAuditFixture(t)
	ctx := context.Background()
	first := a.append(t, "event-1")
	second := a.append(t, "event-2")
	var head audit.Head
	checkError(t, a.f.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		var e error
		head, e = a.service.VerifyChain(tx.Context(), tx, a.chain, audit.Head{Chain: a.chain})
		if e != nil {
			return e
		}
		if head.Sequence != 2 {
			t.Fatal("wrong head")
		}
		_, e = tx.Audits().Append(tx.Context(), audit.Head{Chain: a.chain}, first)
		return e
	}), nil)
	checkError(t, a.f.s.Close(ctx), nil)
	a.f.s = openStore(t, a.f.opts)
	checkError(t, a.f.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		saved, e := tx.Audits().Get(tx.Context(), a.chain, "event-2")
		if e != nil {
			return e
		}
		if saved != second {
			t.Fatal("restart changed signed event")
		}
		_, e = a.service.VerifyChain(tx.Context(), tx, a.chain, head)
		return e
	}), nil)
	stale := head
	stale.Hash[0] ^= 1
	checkError(t, a.f.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		_, e := a.service.VerifyChain(tx.Context(), tx, a.chain, stale)
		return e
	}), core.ErrVersionConflict)
}
func TestAuditCASBadSignatureAndWholeTransactionRollback(t *testing.T) {
	for _, mode := range []string{"error", "panic", "event-write", "bad-signature", "stale"} {
		t.Run(mode, func(t *testing.T) {
			a := newAuditFixture(t)
			ctx := context.Background()
			head := audit.Head{Chain: a.chain}
			signed := a.event(t, "one", head)
			if mode == "bad-signature" {
				signed.Signature[0] ^= 1
			}
			if mode == "event-write" {
				_, e := a.f.s.db.Exec("CREATE TRIGGER fail_audit BEFORE INSERT ON signed_audit_events BEGIN SELECT RAISE(ABORT,'injected'); END")
				checkError(t, e, nil)
			}
			panicked := false
			var err error
			func() {
				defer func() {
					if v := recover(); v != nil {
						panicked = true
						if mode != "panic" {
							panic(v)
						}
					}
				}()
				err = a.f.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
					w, e := tx.Wallets().Get(tx.Context(), a.chain.Wallet)
					if e != nil {
						return e
					}
					v := w.Version
					w.State = core.WalletLocked
					w.RecordVersion = bump(w.RecordVersion)
					if e = tx.Wallets().CompareAndSet(tx.Context(), v, w); e != nil {
						return e
					}
					expected := head
					if mode == "stale" {
						expected.Sequence = 1
						expected.Hash = audit.Hash{1}
					}
					_, e = tx.Audits().Append(tx.Context(), expected, signed)
					if mode == "event-write" {
						return nil
					}
					if e != nil {
						return e
					}
					if mode == "panic" {
						panic("after audit writes")
					}
					return core.ErrInvalidArgument
				})
			}()
			if mode == "panic" {
				if !panicked {
					t.Fatal("panic swallowed")
				}
			} else if err == nil {
				t.Fatal("partial commit")
			}
			checkError(t, a.f.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
				h, e := tx.Audits().Head(tx.Context(), a.chain)
				if e != nil {
					return e
				}
				if h.Sequence != 0 {
					t.Fatal("partial head")
				}
				w, e := tx.Wallets().Get(tx.Context(), a.chain.Wallet)
				if e == nil && w.State != core.WalletActive {
					t.Fatal("partial business change")
				}
				return e
			}), nil)
		})
	}
}
func TestAuditCorruptHistoryAndCommitUnknown(t *testing.T) {
	for _, mode := range []string{"signature", "gap", "head", "commit", "rollback"} {
		t.Run(mode, func(t *testing.T) {
			a := newAuditFixture(t)
			ctx := context.Background()
			first := a.append(t, "first")
			headHash, _ := a.codec.HashSignedAudit(first)
			expected := audit.Head{Chain: a.chain, Sequence: 1, Hash: headHash}
			next := a.event(t, "next", expected)
			if mode == "commit" || mode == "rollback" {
				native := a.f.s.connector.native
				a.f.s.db.SetMaxIdleConns(0)
				if mode == "commit" {
					a.f.s.connector.native = commitAckDriver{native}
				} else {
					a.f.s.connector.native = beforeCommitFailureDriver{native}
				}
				e := a.f.s.WithinTransaction(ctx, func(tx storage.TxPorts) error { _, e := tx.Audits().Append(tx.Context(), expected, next); return e })
				checkError(t, e, core.ErrCommitUnknown)
				a.f.s.connector.native = native
				checkError(t, a.f.s.WithinTransaction(ctx, func(tx storage.TxPorts) error { _, e := tx.Audits().Append(tx.Context(), expected, next); return e }), nil)
				return
			}
			var e error
			switch mode {
			case "signature":
				raw, _ := a.codec.EncodeSignedAudit(first)
				raw[len(raw)-1] ^= 1
				_, e = a.f.s.db.Exec("UPDATE signed_audit_events SET encoded=?", raw)
			case "gap":
				_, e = a.f.s.db.Exec("DELETE FROM signed_audit_events")
			case "head":
				_, e = a.f.s.db.Exec("ALTER TABLE audit_heads RENAME TO hidden_audit_heads")
			}

			checkError(t, e, nil)
			e = a.f.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
				_, e := a.service.VerifyChain(tx.Context(), tx, a.chain, expected)
				return e
			})
			if e == nil {
				t.Fatal("corruption accepted")
			}
		})
	}
}
