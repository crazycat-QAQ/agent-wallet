//go:build linux || darwin

package sqlite

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	journalapp "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/journal"
	audit "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/audit"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/journal"
	outbox "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/outbox"
	secret "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"testing"
	"time"
)

type journalFixture struct {
	a        *auditFixture
	key      ed25519.PrivateKey
	deviceID string
	codec    *canonical.CriticalCodec
}

func newJournalFixture(t *testing.T) *journalFixture {
	t.Helper()
	a := newAuditFixture(t)
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{90}, 32))
	t.Cleanup(func() { clear(key) })
	pub := identity.IdentityPublicKey(key[32:])
	kid := identity.IdentityKeyID(pub)
	id := hex.EncodeToString(kid[:])
	_, e := a.f.s.db.Exec("UPDATE instance_initial_identities SET device_public_key=?,device_key_id=?", pub[:], kid[:])
	checkError(t, e, nil)
	ref := (identity.InstanceIdentityRecord{InstanceID: a.chain.Wallet.InstanceID}).DeviceSecret()
	_, _, _, encrypted := secretFixtures(t)
	encrypted.Purpose = secret.PurposeDeviceAudit
	checkError(t, a.f.s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
		if _, e := tx.Secrets().Put(tx.Context(), ref, nil, encrypted); e != nil {
			return e
		}
		return tx.Identity().CreateDevice(tx.Context(), identity.DeviceCredential{Ref: identity.DeviceCredentialRef{DeviceSubjectRef: identity.DeviceSubjectRef{InstanceID: a.chain.Wallet.InstanceID, DeviceID: id}, CredentialVersion: 1}, SubjectInstanceID: a.chain.Wallet.InstanceID, NodeRole: a.chain.Actor, Key: identity.CredentialKey{PublicKey: pub, KeyID: kid}, Status: identity.CredentialActive, SecretRef: ref, SecretVersion: 1, RecordVersion: repoVersion()})
	}), nil)
	codec, e := canonical.NewCriticalCodec()
	checkError(t, e, nil)
	return &journalFixture{a, key, id, codec}
}
func (j *journalFixture) record(t *testing.T, event audit.SignedEvent, head model.Head) model.SignedRecord {
	t.Helper()
	ah, e := j.a.codec.HashSignedAudit(event)
	checkError(t, e, nil)
	r := model.Record{Version: 1, Chain: j.a.chain, EventID: event.Event.EventID, Sequence: head.Sequence + 1, PreviousHash: head.Hash, AuditHash: ah, Fact: event.Event.Fact, DeviceID: j.deviceID, KeyID: identity.IdentityKeyID(identity.IdentityPublicKey(j.key[32:])), KeyVersion: 1, CreatedAt: time.Now().UTC()}
	h, e := j.codec.HashCritical(r)
	checkError(t, e, nil)
	return model.SignedRecord{Record: r, Signature: identity.MessageSignature(ed25519.Sign(j.key, h[:]))}
}
func (j *journalFixture) criticalAudit(t *testing.T, id string, h audit.Head) audit.SignedEvent {
	t.Helper()
	e := j.a.event(t, id, h)
	e.Event.Fact.Kind = audit.Authorized
	hash, x := j.a.codec.HashAudit(e.Event)
	checkError(t, x, nil)
	e.Signature = identity.MessageSignature(ed25519.Sign(j.a.key, hash[:]))
	return e
}
func TestJournalBusinessAuditOutboxAtomicAndRestore(t *testing.T) {
	j := newJournalFixture(t)
	ctx := context.Background()
	var record model.SignedRecord
	var head model.Head
	checkError(t, j.a.f.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		ah, e := tx.Audits().Head(tx.Context(), j.a.chain)
		if e != nil {
			return e
		}
		event := j.criticalAudit(t, "authorized", ah)
		if _, e = tx.Audits().Append(tx.Context(), ah, event); e != nil {
			return e
		}
		if e = tx.Outbox().Enqueue(tx.Context(), j.a.chain, event.Event.EventID, []outbox.Destination{{ID: "cli", Kind: outbox.CLI}}, time.Now().UTC()); e != nil {
			return e
		}
		jh, e := tx.Journal().Head(tx.Context(), j.a.chain)
		if e != nil {
			return e
		}
		record = j.record(t, event, jh)
		head, e = tx.Journal().Append(tx.Context(), jh, record)
		return e
	}), nil)
	checkError(t, j.a.f.s.Close(ctx), nil)
	j.a.f.s = openStore(t, j.a.f.opts)
	service, e := journalapp.New(j.codec, j.a.codec, func() time.Time { return time.Now().UTC() })
	checkError(t, e, nil)
	checkError(t, j.a.f.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		same, e := tx.Journal().Get(tx.Context(), j.a.chain, "authorized")
		if e != nil {
			return e
		}
		if same != record {
			t.Fatal("restore changed critical proof")
		}
		if _, e = tx.Journal().Append(tx.Context(), model.Head{Chain: j.a.chain}, record); e != nil {
			return e
		}
		verified, e := service.VerifyChain(tx.Context(), tx, j.a.chain, head)
		if e == nil && verified != head {
			t.Fatal("head changed")
		}
		return e
	}), nil)
}
func TestJournalFaultRollsBackEveryFoundation(t *testing.T) {
	for _, fault := range []string{"head", "record", "callback", "signature", "audit-binding"} {
		t.Run(fault, func(t *testing.T) {
			j := newJournalFixture(t)
			ctx := context.Background()
			if fault == "head" || fault == "record" {
				table := "critical_journal_heads"
				if fault == "record" {
					table = "signed_critical_records"
				}
				_, e := j.a.f.s.db.Exec("CREATE TRIGGER fail_journal BEFORE INSERT ON " + table + " BEGIN SELECT RAISE(ABORT,'injected'); END")
				checkError(t, e, nil)
			}
			e := j.a.f.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
				w, e := tx.Wallets().Get(tx.Context(), j.a.chain.Wallet)
				if e != nil {
					return e
				}
				v := w.Version
				w.State = core.WalletLocked
				w.RecordVersion = bump(w.RecordVersion)
				if e = tx.Wallets().CompareAndSet(tx.Context(), v, w); e != nil {
					return e
				}
				ah := audit.Head{Chain: j.a.chain}
				event := j.criticalAudit(t, "atomic", ah)
				if _, e = tx.Audits().Append(tx.Context(), ah, event); e != nil {
					return e
				}
				if e = tx.Outbox().Enqueue(tx.Context(), j.a.chain, "atomic", []outbox.Destination{{ID: "cli", Kind: outbox.CLI}}, time.Now().UTC()); e != nil {
					return e
				}
				record := j.record(t, event, model.Head{Chain: j.a.chain})
				if fault == "signature" {
					record.Signature[0] ^= 1
				}
				if fault == "audit-binding" {
					record.Record.AuditHash[0] ^= 1
					hash, _ := j.codec.HashCritical(record.Record)
					record.Signature = identity.MessageSignature(ed25519.Sign(j.key, hash[:]))
				}
				_, e = tx.Journal().Append(tx.Context(), model.Head{Chain: j.a.chain}, record)
				if fault == "record" {
					return nil
				}
				if e != nil {
					return e
				}
				return core.ErrInvalidArgument
			})
			if e == nil {
				t.Fatal("partial critical transaction committed")
			}
			for _, table := range []string{"signed_audit_events", "event_outbox", "critical_journal_heads", "signed_critical_records"} {
				var count int
				checkError(t, j.a.f.s.db.QueryRow("SELECT count(*) FROM "+table).Scan(&count), nil)
				if count != 0 {
					t.Fatal("partial foundation", table)
				}
			}
			checkError(t, j.a.f.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
				w, e := tx.Wallets().Get(tx.Context(), j.a.chain.Wallet)
				if e == nil && w.State != core.WalletActive {
					t.Fatal("partial business state")
				}
				return e
			}), nil)
		})
	}
}
func TestJournalCASCommitUnknownAndNoSeparateCommit(t *testing.T) {
	for _, mode := range []string{"commit", "rollback"} {
		t.Run(mode, func(t *testing.T) {
			j := newJournalFixture(t)
			ctx := context.Background()
			var record model.SignedRecord
			native := j.a.f.s.connector.native
			j.a.f.s.db.SetMaxIdleConns(0)
			if mode == "commit" {
				j.a.f.s.connector.native = commitAckDriver{native}
			} else {
				j.a.f.s.connector.native = beforeCommitFailureDriver{native}
			}
			e := j.a.f.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
				h := audit.Head{Chain: j.a.chain}
				event := j.criticalAudit(t, "unknown", h)
				if _, e := tx.Audits().Append(tx.Context(), h, event); e != nil {
					return e
				}
				record = j.record(t, event, model.Head{Chain: j.a.chain})
				_, e := tx.Journal().Append(tx.Context(), model.Head{Chain: j.a.chain}, record)
				return e
			})
			checkError(t, e, core.ErrCommitUnknown)
			j.a.f.s.connector.native = native
			e = j.a.f.s.WithinTransaction(ctx, func(tx storage.TxPorts) error { _, e := tx.Journal().Get(tx.Context(), j.a.chain, "unknown"); return e })
			if mode == "commit" {
				checkError(t, e, nil)
			} else {
				checkError(t, e, core.ErrNotFound)
			}
		})
	}
}
