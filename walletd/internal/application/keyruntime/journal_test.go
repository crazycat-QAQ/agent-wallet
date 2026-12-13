//go:build linux || darwin

package keyruntime

import (
	"context"
	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	crypt "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/identity"
	auditapp "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/audit"
	journalapp "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/journal"
	audit "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/audit"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	journal "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/journal"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"testing"
	"time"
)

func TestJournalRuntimeActualDeviceAuditSeparation(t *testing.T) {
	ctx := context.Background()
	r, store, req, initial := deviceRuntimeFixture(t, true, core.RoleLocal)
	lease := unsealRuntime(t, r, req.Password)
	seedServiceWallet(t, store, walletRef("critical-wallet"), core.WalletLocalHD)
	ac, e := canonical.NewAuditCodec()
	expect(t, e, nil)
	as, e := crypt.NewAuditSignatures(ac)
	expect(t, e, nil)
	ar, e := NewAuditRuntime(r, as)
	expect(t, e, nil)
	auditSession, e := ar.BeginAudit(ctx, lease)
	expect(t, e, nil)
	defer auditSession.Close()
	auditService, e := auditapp.New(ac, func() time.Time { return time.Now().UTC() })
	expect(t, e, nil)
	jc, e := canonical.NewCriticalCodec()
	expect(t, e, nil)
	js, e := crypt.NewCriticalSignatures(jc)
	expect(t, e, nil)
	jr, e := NewJournalRuntime(r, js)
	expect(t, e, nil)
	journalSession, e := jr.BeginJournal(ctx, lease)
	expect(t, e, nil)
	defer journalSession.Close()
	service, e := journalapp.New(jc, ac, func() time.Time { return time.Now().UTC() })
	expect(t, e, nil)
	chain := audit.Chain{Environment: "test", Wallet: walletRef("critical-wallet"), Actor: core.RoleLocal}
	var signed journal.SignedRecord
	expect(t, store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		_, e := auditService.Append(tx.Context(), tx, auditSession, audit.Request{Chain: chain, EventID: "gate-event", Fact: audit.Fact{Kind: audit.ExposureLocked, SubjectID: "gate", Version: 1, StateHash: [32]byte{1}}})
		if e != nil {
			return e
		}
		signed, e = service.Append(tx.Context(), tx, journalSession, chain, "gate-event")
		return e
	}), nil)
	expect(t, js.VerifyCritical(ctx, initial.Identity.DevicePublicKey, signed), nil)
	if e = js.VerifyCritical(ctx, initial.Identity.AuditPublicKey, signed); e == nil {
		t.Fatal("Audit key substituted for Device key")
	}
	journalSession.Close()
	auditSession.Close()
	expect(t, r.InstanceLocker().Seal(ctx, testInstance), nil)
	s, e := jr.BeginJournal(ctx, lease)
	if e == nil || s != nil {
		t.Fatal("sealed Journal signer")
	}
}
