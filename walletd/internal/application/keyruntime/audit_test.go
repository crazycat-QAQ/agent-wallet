//go:build linux || darwin

package keyruntime

import (
	"context"
	"encoding/json"
	"errors"
	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	identityadapter "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/identity"
	auditapp "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/audit"
	audit "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/audit"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	secret "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	protocol "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"testing"
	"time"
)

func TestAuditRuntimeRealKeySameTransactionAndSeal(t *testing.T) {
	ctx := context.Background()
	r, store, req, initial := deviceRuntimeFixture(t, true, core.RoleLocal)
	lease := unsealRuntime(t, r, req.Password)
	seedServiceWallet(t, store, walletRef("audit-wallet"), core.WalletLocalHD)
	codec, e := canonical.NewAuditCodec()
	expect(t, e, nil)
	sig, e := identityadapter.NewAuditSignatures(codec)
	expect(t, e, nil)
	access, e := NewAuditRuntime(r, sig)
	expect(t, e, nil)
	session, e := access.BeginAudit(ctx, lease)
	expect(t, e, nil)
	defer session.Close()
	if _, e = json.Marshal(session); !errors.Is(e, core.ErrSecretEncoding) {
		t.Fatal("session serializable")
	}
	service, e := auditapp.New(codec, func() time.Time { return time.Now().UTC() })
	expect(t, e, nil)
	chain := audit.Chain{Environment: "test", Wallet: walletRef("audit-wallet"), Actor: core.RoleLocal}
	q := audit.Request{Chain: chain, EventID: "real-audit", Fact: audit.Fact{Kind: audit.Prepared, SubjectID: "job", Version: 2, StateHash: [32]byte{1}}}
	var signed audit.SignedEvent
	expect(t, store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		var e error
		signed, e = service.Append(tx.Context(), tx, session, q)
		return e
	}), nil)
	expect(t, sig.VerifyAudit(ctx, initial.Identity.AuditPublicKey, signed), nil)
	expect(t, store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		same, e := service.Append(tx.Context(), tx, session, q)
		if e == nil && same != signed {
			t.Fatal("repeat changed audit")
		}
		return e
	}), nil)
	session.Close()
	expect(t, r.InstanceLocker().Seal(ctx, testInstance), nil)
	_, e = access.BeginAudit(ctx, lease)
	if e == nil {
		t.Fatal("sealed runtime signed")
	}
}

type heldAuditSignature struct {
	base    protocol.AuditSignatures
	started chan struct{}
}

func (h heldAuditSignature) SignAudit(ctx context.Context, seed secret.SecretBytes, event audit.Event) (audit.SignedEvent, error) {
	err := seed.Use(func(_ []byte) error { close(h.started); <-ctx.Done(); return ctx.Err() })
	return audit.SignedEvent{}, err
}
func (h heldAuditSignature) VerifyAudit(ctx context.Context, key identity.IdentityPublicKey, event audit.SignedEvent) error {
	return h.base.VerifyAudit(ctx, key, event)
}
func TestAuditSealCancelsAndDrainsActiveSeedUse(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	r, store, req, _ := deviceRuntimeFixture(t, false, core.RoleLocal)
	lease := unsealRuntime(t, r, req.Password)
	seedServiceWallet(t, store, walletRef("seal-audit"), core.WalletLocalHD)
	codec, _ := canonical.NewAuditCodec()
	sig, _ := identityadapter.NewAuditSignatures(codec)
	started := make(chan struct{})
	access, e := NewAuditRuntime(r, heldAuditSignature{sig, started})
	expect(t, e, nil)
	session, e := access.BeginAudit(ctx, lease)
	expect(t, e, nil)
	defer session.Close()
	service, _ := auditapp.New(codec, func() time.Time { return time.Now().UTC() })
	done := make(chan error, 1)
	go func() {
		done <- store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
			_, e := service.Append(tx.Context(), tx, session, audit.Request{Chain: audit.Chain{Environment: "test", Wallet: walletRef("seal-audit"), Actor: core.RoleLocal}, EventID: "blocked", Fact: audit.Fact{Kind: audit.Prepared, SubjectID: "job", Version: 1, StateHash: [32]byte{1}}})
			return e
		})
	}()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("signing never started")
	}
	expect(t, r.InstanceLocker().Seal(ctx, testInstance), nil)
	select {
	case e := <-done:
		if e == nil {
			t.Fatal("revoked signature committed")
		}
	case <-ctx.Done():
		t.Fatal("Seal did not drain")
	}
}
