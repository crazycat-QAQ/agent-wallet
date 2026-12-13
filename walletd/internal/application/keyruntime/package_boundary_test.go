//go:build linux || darwin

package keyruntime

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/bip39mnemonic"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/entropy"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/envelopecipher"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/keyderivation"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/localhd"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/password"
	requestauth "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/auth"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	walletmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	cryptoports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/crypto"
	protocolports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"strings"
	"testing"
	"time"
)

func TestInitializationRetryPreservesAdvancedOwnerChainAcrossPackages(t *testing.T) {
	r, store, req, initial := deviceRuntimeFixture(t, false, domaincore.RoleLocal)
	a, e := requestauth.NewAuthenticators(store, r.identity.codec.(protocolports.CanonicalCodec), r.identity.signatures, requestauth.AuthenticationOptions{InstanceID: testInstance, NodeRole: domaincore.RoleLocal})
	expect(t, e, nil)
	m := req.Authorization
	m.Message.Header.BodyType = "wallet.create.v1"
	m.Message.Header.BodyHash = identitymodel.MessageDigest{7}
	m.Message.MessageID = "after-initialization"
	m.Message.Request = identitymodel.RequestBinding{RequestID: "after-init", IdempotencyKey: "after-init"}
	m.Message.CommandSequence = 2
	m.Message.PreviousCommandHash = initial.Identity.OwnerCommandHash
	h, e := r.identity.codec.(protocolports.CanonicalCodec).HashOwnerCommand(m.Message)
	expect(t, e, nil)
	private := authenticationPrivate(t, 51)
	m.Signature = identitymodel.MessageSignature(ed25519.Sign(private, h[:]))
	p, e := a.VerifyOwnerCommand(context.Background(), m)
	expect(t, e, nil)
	g, e := requestauth.NewReplayGuard(store, requestauth.AuthenticationOptions{InstanceID: testInstance, NodeRole: domaincore.RoleLocal})
	expect(t, e, nil)
	_, e = g.Execute(context.Background(), p, identitymodel.ReplayExecution{OperationID: "after-init", BodyType: p.BodyType(), BodyHash: p.BodyHash()}, func(context.Context, storageports.TxPorts, domaincore.OperationRef) ([]byte, error) {
		return []byte("public-result"), nil
	})
	expect(t, e, nil)
	init := identityInitializer(t, store, true)
	again, e := init.Initialize(context.Background(), req)
	expect(t, e, nil)
	if again.Identity.OwnerCommandHash != initial.Identity.OwnerCommandHash {
		t.Fatal("retry replaced original genesis")
	}
	expect(t, store.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error {
		head, e := tx.Replay().GetOwnerHead(tx.Context(), testInstance)
		if e == nil && (head.Sequence != 2 || head.CommandHash != p.SigningHash()) {
			t.Fatal("initialization retry reset advanced chain")
		}
		return e
	}), nil)
}

type creationDrainCipher struct {
	cryptoports.EnvelopeCipher
	entered chan struct{}
	resume  chan struct{}
	buffer  []byte
}

func (c *creationDrainCipher) Encrypt(ctx context.Context, plain secretmodel.SecretBytes, aad secretmodel.SecretAAD, key secretmodel.DataKeyHandle) (secretmodel.EncryptedSecretEnvelope, error) {
	derived, e := key.Derive(aad.Secret.Type.Purpose())
	defer derived.Destroy()
	if e != nil {
		return secretmodel.EncryptedSecretEnvelope{}, e
	}
	e = derived.Use(func(raw []byte) error { c.buffer = raw; close(c.entered); <-c.resume; return nil })
	if e != nil {
		return secretmodel.EncryptedSecretEnvelope{}, e
	}
	return c.EnvelopeCipher.Encrypt(ctx, plain, aad, key)
}

func TestWalletCreationSessionCloseRetainsBorrowUntilEncryptionDrains(t *testing.T) {
	store, _ := serviceStore(t)
	r, e := NewKeyRuntime(store, entropy.System{}, keyderivation.HKDFSHA256{}, password.Registry{}, runtimeOptions())
	expect(t, e, nil)
	t.Cleanup(func() { closeRuntime(t, r) })
	pwd := testSecret(t, "CANARY-creation-session-password")
	_, e = r.Instances().Create(context.Background(), testInstance, secretmodel.InstanceKeyProtectionRequest{ProtectorID: secretmodel.ProtectorPassword, Password: pwd})
	expect(t, e, nil)
	lease := unsealRuntime(t, r, pwd)
	cipher := &creationDrainCipher{EnvelopeCipher: envelopecipher.XChaCha20Poly1305{}, entered: make(chan struct{}), resume: make(chan struct{})}
	access, e := NewWalletCreationRuntime(r, cipher)
	expect(t, e, nil)
	session, e := access.BeginCreation(context.Background(), walletmodel.LocalHDCandidateRequest{InstanceID: testInstance, CreationID: "drain-creation", Lease: lease, Password: pwd})
	expect(t, e, nil)
	defer session.Close()
	_, e = json.Marshal(struct{ Session any }{session})
	expect(t, e, domaincore.ErrSecretEncoding)
	if strings.Contains(fmt.Sprintf("%+v", session), "CANARY") {
		t.Fatal("session formatting exposed a secret")
	}
	material, e := (bip39mnemonic.Importer{}).Import(context.Background(), testSecret(t, "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"), nil)
	expect(t, e, nil)
	defer material.Destroy()
	root, e := (localhd.RootDeriver{}).RootIdentity(context.Background(), material.Seed)
	expect(t, e, nil)
	record := walletmodel.LocalHDRootRecord{Creation: walletmodel.LocalHDCreation{Binding: walletmodel.RootKeyBinding{Ref: walletRef("drain-wallet"), KeyRef: "drain-key"}, CreationID: "drain-creation", Kind: walletmodel.LocalHDImport, CreatedAt: time.Now().UTC()}, BackendID: walletmodel.LocalHDBackendID, Root: root, Encoding: material.Encoding, DataKeyVersion: 1}
	done := make(chan error, 1)
	go func() { _, _, e := session.Encrypt(record, material); done <- e }()
	<-cipher.entered
	session.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	expect(t, r.Close(ctx), context.DeadlineExceeded)
	r.cache.mu.Lock()
	borrows, inflight := r.cache.borrows, r.cache.inflight
	r.cache.mu.Unlock()
	if borrows != 1 || inflight != 1 {
		t.Fatal("session released runtime ownership before secret use drained")
	}
	close(cipher.resume)
	if e := <-done; e == nil {
		t.Fatal("revoked session returned ciphertext")
	}
	expect(t, r.Close(context.Background()), nil)
	if !bytes.Equal(cipher.buffer, make([]byte, len(cipher.buffer))) {
		t.Fatal("derived key was not cleared")
	}
}
