//go:build linux || darwin

package policy_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	identityadapter "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/localfs"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/sqlite"
	authapp "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/auth"
	app "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/policy"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/policy"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/storage"
	ports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"github.com/crazycat-QAQ/agent-wallet/walletd/tests/policyvectors"
)

type bindingsFixture struct {
	store         *sqlite.Store
	opts          sqlite.Options
	manager       *app.AgentBindings
	codec         *canonicalcbor.PolicyManifestCodec
	identityCodec *canonicalcbor.Codec
	signatures    *identityadapter.Ed25519
	owner         ed25519.PrivateKey
	agent         ed25519.PrivateKey
	fields        model.ManifestFields
	at            time.Time
}

func testBindingKey(private ed25519.PrivateKey) identity.CredentialKey {
	key := identity.IdentityPublicKey(private[32:])
	return identity.CredentialKey{PublicKey: key, KeyID: identity.IdentityKeyID(key)}
}
func bindingPrivate(n byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{n}, 32))
}
func newBindingsFixture(t *testing.T) *bindingsFixture {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	f := &bindingsFixture{opts: sqlite.Options{Directory: localfs.Options{Path: filepath.Join(root, "instance"), DevelopmentMode: true}}, at: time.Now().UTC().Truncate(time.Millisecond)}
	f.store, err = sqlite.Open(context.Background(), f.opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := f.store.Close(context.Background()); err != nil {
			t.Error(err)
		}
	})
	f.codec, _ = canonicalcbor.NewPolicyManifestCodec()
	f.identityCodec, _ = canonicalcbor.New()
	f.signatures, _ = identityadapter.New(f.identityCodec)
	ms, _ := identityadapter.NewPolicySignatures(f.codec)
	f.manager, err = app.NewAgentBindings(f.codec, ms, f.signatures, func() time.Time { return f.at })
	if err != nil {
		t.Fatal(err)
	}
	f.owner = ed25519.NewKeyFromSeed(policyvectors.Hex(t, policyvectors.OwnerSeedHex))
	f.agent = ed25519.NewKeyFromSeed(policyvectors.Hex(t, policyvectors.AgentSeedHex))
	f.fields = policyvectors.Load(t)[0].Fields(t)
	f.fields.NotBefore = identity.MessageTime(f.at.Add(-time.Minute).UnixMilli())
	f.fields.ExpiresAt = identity.MessageTime(f.at.Add(time.Hour).UnixMilli())
	err = f.store.WithinTransaction(context.Background(), func(tx ports.TxPorts) error {
		c := tx.Context()
		record := core.RecordVersion{Version: 1, CreatedAt: f.at.Add(-time.Hour), UpdatedAt: f.at.Add(-time.Hour)}
		parent := storage.InstanceMetadata{ID: f.fields.Scope.Wallet.InstanceID, NodeRole: core.RoleLocal, Environment: f.fields.Scope.Environment, State: core.InstanceUninitialized, RecordVersion: record}
		if e := tx.Instances().Create(c, parent); e != nil {
			return e
		}
		parent.State = core.InstanceInitialized
		parent.OwnerPublicKeyVersion = 1
		parent.Version = 2
		if e := tx.Instances().CompareAndSet(c, 1, parent); e != nil {
			return e
		}
		owner := identity.OwnerCredential{Ref: identity.OwnerCredentialRef{InstanceID: parent.ID, CredentialVersion: 1}, Key: testBindingKey(f.owner), Status: identity.CredentialActive, RecordVersion: record}
		if e := tx.Identity().CreateOwner(c, owner); e != nil {
			return e
		}
		wallet := storage.WalletMetadata{Ref: f.fields.Scope.Wallet, Mode: core.WalletLocalHD, State: core.WalletCreatePending, RecordVersion: record}
		if e := tx.Wallets().Create(c, wallet); e != nil {
			return e
		}
		for _, state := range []core.WalletState{core.WalletMaterialStaged, core.WalletBackupReady, core.WalletCommitting, core.WalletActive, core.WalletLocked} {
			expected := wallet.Version
			wallet.State = state
			wallet.Version++
			if e := tx.Wallets().CompareAndSet(c, expected, wallet); e != nil {
				return e
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return f
}
func (f *bindingsFixture) request(t testing.TB, fields model.ManifestFields, private ed25519.PrivateKey, proof bool) app.BindingRequest {
	t.Helper()
	m, err := model.NewManifest(fields)
	if err != nil {
		t.Fatal(err)
	}
	h, err := f.codec.HashManifest(m)
	if err != nil {
		t.Fatal(err)
	}
	q := app.BindingRequest{Signed: model.SignedManifest{Manifest: m, Signature: identity.MessageSignature(ed25519.Sign(f.owner, h[:]))}}
	if proof {
		message, err := model.AgentBindingProofMessage(m, h, identity.MessageTime(f.at.UnixMilli()), identity.MessageTime(f.at.Add(time.Minute).UnixMilli()))
		if err != nil {
			t.Fatal(err)
		}
		digest, err := f.identityCodec.HashAgentRequest(message)
		if err != nil {
			t.Fatal(err)
		}
		q.Possession = identity.SignedAgentRequest{Message: message, Signature: identity.MessageSignature(ed25519.Sign(private, digest[:]))}
	}
	return q
}
func (f *bindingsFixture) authority(t testing.TB, current model.Manifest) app.BindingAuthority {
	t.Helper()
	a := app.BindingAuthority{Head: model.Head{Scope: f.fields.Scope}, Current: current}
	if current.Validate() == nil {
		a.Head.Version = current.Fields().PolicyVersion
		var err error
		a.Head.Hash, err = f.codec.HashManifest(current)
		if err != nil {
			t.Fatal(err)
		}
	}
	return a
}
func (f *bindingsFixture) prepare(t testing.TB, a app.BindingAuthority, q app.BindingRequest) *app.BindingPreparation {
	t.Helper()
	var p *app.BindingPreparation
	err := f.store.WithinTransaction(context.Background(), func(tx ports.TxPorts) error { var e error; p, e = f.manager.Prepare(tx.Context(), tx, a, q); return e })
	if err != nil {
		t.Fatal(err)
	}
	return p
}
func (f *bindingsFixture) apply(t testing.TB, a app.BindingAuthority, p *app.BindingPreparation) app.BindingEffect {
	t.Helper()
	var result app.BindingEffect
	err := f.store.WithinTransaction(context.Background(), func(tx ports.TxPorts) error {
		var e error
		result, e = f.manager.Apply(tx.Context(), tx, a, p)
		return e
	})
	if err != nil {
		t.Fatal(err)
	}
	return result
}
func (f *bindingsFixture) next(t testing.TB, current model.Manifest) model.ManifestFields {
	t.Helper()
	fields := current.Fields()
	fields.PolicyVersion++
	var err error
	fields.PreviousPolicyHash, err = f.codec.HashManifest(current)
	if err != nil {
		t.Fatal(err)
	}
	return fields
}
func (f *bindingsFixture) assertAPIIdentity(t testing.TB, credential identity.AgentCredential, key ed25519.PrivateKey, allowed bool) {
	t.Helper()
	auth, err := authapp.NewAuthenticators(f.store, f.identityCodec, f.signatures, authapp.AuthenticationOptions{InstanceID: f.fields.Scope.Wallet.InstanceID, NodeRole: core.RoleLocal})
	if err != nil {
		t.Fatal(err)
	}
	m := identity.AgentRequest{Header: identity.MessageHeader{APIVersion: 1, Domain: identity.DomainAgentRequest, Environment: f.fields.Scope.Environment, Resource: identity.MessageResource{Kind: identity.ResourceWallet, InstanceID: credential.Ref.Wallet.InstanceID, WalletID: credential.Ref.Wallet.WalletID}, Algorithm: identity.AlgorithmEd25519, KeyID: credential.Key.KeyID, CredentialVersion: core.StateVersion(credential.Ref.CredentialVersion), BodyType: "wallet.read.v1", BodyHash: identity.MessageDigest{9}}, AgentID: credential.Ref.AgentID, Replay: identity.SessionReplay{MessageID: "read-agent", SessionID: "read-session", Sequence: 1, IssuedAt: identity.MessageTime(f.at.UnixMilli()), Expiry: identity.MessageTime(f.at.Add(time.Minute).UnixMilli())}, Request: identity.RequestBinding{RequestID: "read-agent", IdempotencyKey: "read-agent"}}
	h, _ := f.identityCodec.HashAgentRequest(m)
	p, e := auth.VerifyAgentRequest(context.Background(), identity.SignedAgentRequest{Message: m, Signature: identity.MessageSignature(ed25519.Sign(key, h[:]))})
	if allowed {
		if e != nil || p == nil {
			t.Fatal("current Agent not authenticated", e)
		}
	} else if e == nil || p != nil {
		t.Fatal("old/inactive Agent authenticated", e)
	}
}

func TestAgentBindingRealSQLiteLifecycleAndOldAuthentication(t *testing.T) {
	f := newBindingsFixture(t)
	empty := f.authority(t, model.Manifest{})
	q := f.request(t, f.fields, f.agent, true)
	prepared := f.prepare(t, empty, q)
	if prepared.Kind() != model.BindingEnroll {
		t.Fatal(prepared.Kind())
	}
	err := f.store.WithinTransaction(context.Background(), func(tx ports.TxPorts) error {
		_, e := tx.Identity().GetActiveAgent(tx.Context(), f.fields.Scope.Wallet)
		if !errors.Is(e, core.ErrNotFound) {
			t.Fatal("Prepare wrote credentials", e)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	first := f.apply(t, empty, prepared)
	f.assertAPIIdentity(t, first.Credential, f.agent, true)
	current := q.Signed.Manifest
	a := f.authority(t, current)
	// An exact policy retry may retain its valid original possession proof.
	retry := f.prepare(t, a, q)
	if retry.Kind() != model.BindingKeep {
		t.Fatal(retry.Kind())
	}
	same := f.apply(t, a, retry)
	if !model.SameAgentCredential(first.Credential, same.Credential) {
		t.Fatal("retry changed credential")
	}
	fields := f.next(t, current)
	nextKey := bindingPrivate(31)
	fields.Agent.AgentID = "agent-2"
	fields.Agent.Key = testBindingKey(nextKey)
	fields.Agent.BindingVersion = 2
	fields.Agent.CredentialVersion = 1
	q = f.request(t, fields, nextKey, true)
	p := f.prepare(t, a, q)
	if p.Kind() != model.BindingReplace {
		t.Fatal(p.Kind())
	}
	second := f.apply(t, a, p)
	f.assertAPIIdentity(t, first.Credential, f.agent, false)
	f.assertAPIIdentity(t, second.Credential, nextKey, true)
	current = q.Signed.Manifest
	a = f.authority(t, current)
	fields = f.next(t, current)
	fields.Agent.Scopes = []string{"wallet.read"}
	fields.Agent.CredentialVersion++
	fields.Agent.BindingVersion++
	q = f.request(t, fields, nextKey, true)
	p = f.prepare(t, a, q)
	body := identity.AgentRotationBody{Wallet: fields.Scope.Wallet, OperationID: "rotate-in-policy", AgentID: fields.Agent.AgentID, ExpectedCredentialVersion: 1, ExpectedRecordVersion: 2, ExpectedBindingVersion: 2, PublicKey: fields.Agent.Key.PublicKey, Scopes: fields.Agent.Scopes}
	if err = p.CheckRotationBody(body); err != nil {
		t.Fatal(err)
	}
	third := f.apply(t, a, p)
	f.assertAPIIdentity(t, second.Credential, nextKey, false)
	f.assertAPIIdentity(t, third.Credential, nextKey, true)
	current = q.Signed.Manifest
	for _, status := range []identity.CredentialStatus{identity.CredentialSuspended, identity.CredentialActive, identity.CredentialRevoked} {
		a = f.authority(t, current)
		fields = f.next(t, current)
		fields.Agent.Status = status
		q = f.request(t, fields, nextKey, status == identity.CredentialActive)
		p = f.prepare(t, a, q)
		out := f.apply(t, a, p)
		if out.Credential.Ref.CredentialVersion != 2 || out.Credential.BindingVersion != 3 {
			t.Fatal("status change reset versions")
		}
		f.assertAPIIdentity(t, out.Credential, nextKey, status == identity.CredentialActive)
		current = q.Signed.Manifest
	}
	// No active row remains, but historical versions still constrain replacement.
	a = f.authority(t, current)
	fields = f.next(t, current)
	fields.Agent.AgentID = "agent-3"
	fields.Agent.Key = testBindingKey(bindingPrivate(32))
	fields.Agent.CredentialVersion = 1
	fields.Agent.BindingVersion = 4
	fields.Agent.Status = identity.CredentialActive
	q = f.request(t, fields, bindingPrivate(32), true)
	f.apply(t, a, f.prepare(t, a, q))
	current = q.Signed.Manifest
	// Returning to agent-2 consumes its next credential, not generation 1.
	a = f.authority(t, current)
	fields = f.next(t, current)
	fields.Agent.AgentID = "agent-2"
	fields.Agent.Key = testBindingKey(bindingPrivate(33))
	fields.Agent.CredentialVersion = 3
	fields.Agent.BindingVersion = 5
	q = f.request(t, fields, bindingPrivate(33), true)
	final := f.apply(t, a, f.prepare(t, a, q))
	if final.Credential.Ref.CredentialVersion != 3 || final.Credential.BindingVersion != 5 {
		t.Fatal("history reset")
	}
	if err = f.store.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	f.store, err = sqlite.Open(context.Background(), f.opts)
	if err != nil {
		t.Fatal(err)
	}
	err = f.store.WithinTransaction(context.Background(), func(tx ports.TxPorts) error {
		got, e := tx.Identity().GetActiveAgent(tx.Context(), f.fields.Scope.Wallet)
		if e == nil && !model.SameAgentCredential(got, final.Credential) {
			t.Fatal("restart changed binding")
		}
		return e
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestAgentBindingRejectsProofManifestAndSourceConfusion(t *testing.T) {
	f := newBindingsFixture(t)
	a := f.authority(t, model.Manifest{})
	q := f.request(t, f.fields, f.agent, true)
	cases := map[string]func(*app.BindingAuthority, *app.BindingRequest){
		"missing proof": func(_ *app.BindingAuthority, q *app.BindingRequest) { q.Possession = identity.SignedAgentRequest{} }, "wrong signer": func(_ *app.BindingAuthority, q *app.BindingRequest) { q.Possession.Signature = q.Signed.Signature }, "corrupt Owner signature": func(_ *app.BindingAuthority, q *app.BindingRequest) { q.Signed.Signature[0] ^= 1 },
		"wrong manifest hash": func(_ *app.BindingAuthority, q *app.BindingRequest) { q.Possession.Message.Header.BodyHash[0] ^= 1 }, "wrong Agent": func(_ *app.BindingAuthority, q *app.BindingRequest) { q.Possession.Message.AgentID = "other" }, "wrong credential": func(_ *app.BindingAuthority, q *app.BindingRequest) { q.Possession.Message.Header.CredentialVersion++ }, "wrong domain": func(_ *app.BindingAuthority, q *app.BindingRequest) {
			q.Possession.Message.Header.Domain = identity.DomainOwnerCommand
		}, "wrong body": func(_ *app.BindingAuthority, q *app.BindingRequest) {
			q.Possession.Message.Header.BodyType = "wallet.read.v1"
		}, "wrong replay sequence": func(_ *app.BindingAuthority, q *app.BindingRequest) { q.Possession.Message.Replay.Sequence++ }, "wrong request": func(_ *app.BindingAuthority, q *app.BindingRequest) { q.Possession.Message.Request.RequestID = "other" }, "wrong session": func(_ *app.BindingAuthority, q *app.BindingRequest) { q.Possession.Message.Replay.SessionID = "other" },
		"future proof": func(_ *app.BindingAuthority, q *app.BindingRequest) { q.Possession.Message.Replay.IssuedAt++ }, "expired proof": func(_ *app.BindingAuthority, q *app.BindingRequest) {
			q.Possession.Message.Replay.Expiry = identity.MessageTime(f.at.UnixMilli())
		}, "long proof": func(_ *app.BindingAuthority, q *app.BindingRequest) {
			q.Possession.Message.Replay.Expiry = q.Possession.Message.Replay.IssuedAt + model.MaxBindingProofLifetimeMilliseconds + 1
		},
		"foreign scope": func(a *app.BindingAuthority, _ *app.BindingRequest) { a.Head.Scope.Wallet.WalletID = "other" }, "fake existing head": func(a *app.BindingAuthority, _ *app.BindingRequest) {
			a.Head.Version = 1
			a.Head.Hash = model.ManifestHash{1}
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			badA, badQ := a, q
			mutate(&badA, &badQ)
			err := f.store.WithinTransaction(context.Background(), func(tx ports.TxPorts) error {
				p, e := f.manager.Prepare(tx.Context(), tx, badA, badQ)
				if e == nil || p != nil {
					t.Fatal("bad proof/source accepted", e)
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
		})
	}
	// A mathematically valid but unrelated API proof is still not possession of
	// this exact Manifest; re-sign a modified header to exercise semantic checks.
	bad := q
	bad.Possession.Message.Header.BodyType = "wallet.read.v1"
	digest, _ := f.identityCodec.HashAgentRequest(bad.Possession.Message)
	bad.Possession.Signature = identity.MessageSignature(ed25519.Sign(f.agent, digest[:]))
	err := f.store.WithinTransaction(context.Background(), func(tx ports.TxPorts) error {
		p, e := f.manager.Prepare(tx.Context(), tx, a, bad)
		if e == nil || p != nil {
			t.Fatal("unrelated valid signature accepted")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestAgentBindingOuterTransactionRollbackAndStalePreparation(t *testing.T) {
	f := newBindingsFixture(t)
	a := f.authority(t, model.Manifest{})
	q := f.request(t, f.fields, f.agent, true)
	p := f.prepare(t, a, q)
	injected := errors.New("outer-policy-save-failed")
	err := f.store.WithinTransaction(context.Background(), func(tx ports.TxPorts) error {
		if _, e := f.manager.Apply(tx.Context(), tx, a, p); e != nil {
			return e
		}
		record := core.RecordVersion{Version: 1, CreatedAt: f.at, UpdatedAt: f.at}
		if e := tx.Operations().Create(tx.Context(), storage.OperationRecord{Ref: core.OperationRef{Scope: core.OperationScope{InstanceID: f.fields.Scope.Wallet.InstanceID, WalletID: f.fields.Scope.Wallet.WalletID}, OperationID: "policy-atomic-marker"}, Kind: core.OperationAuthenticatedRequest, State: core.OperationPending, RecordVersion: record}); e != nil {
			return e
		}
		return injected
	})
	if !errors.Is(err, injected) {
		t.Fatal(err)
	}
	err = f.store.WithinTransaction(context.Background(), func(tx ports.TxPorts) error {
		if _, e := tx.Identity().GetLatestAgentBinding(tx.Context(), f.fields.Scope.Wallet); !errors.Is(e, core.ErrNotFound) {
			t.Fatal("rolled back Agent persisted", e)
		}
		if _, e := tx.Operations().Get(tx.Context(), core.OperationRef{Scope: core.OperationScope{InstanceID: f.fields.Scope.Wallet.InstanceID, WalletID: f.fields.Scope.Wallet.WalletID}, OperationID: "policy-atomic-marker"}); !errors.Is(e, core.ErrNotFound) {
			t.Fatal("rolled back policy marker persisted", e)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	first := f.apply(t, a, p)
	err = f.store.WithinTransaction(context.Background(), func(tx ports.TxPorts) error {
		out, e := f.manager.Apply(tx.Context(), tx, a, p)
		if e == nil || !reflect.DeepEqual(out, app.BindingEffect{}) {
			t.Fatal("stale preparation accepted", e)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// Credentials rotated outside the current Manifest cannot be silently adopted
	// as a new policy head or repaired by replaying an older declaration.
	current := q.Signed.Manifest
	a = f.authority(t, current)
	fields := f.next(t, current)
	q = f.request(t, fields, f.agent, false)
	err = f.store.WithinTransaction(context.Background(), func(tx ports.TxPorts) error {
		changed := first.Credential.Clone()
		changed.Status = identity.CredentialSuspended
		changed.Version++
		return tx.Identity().CompareAndSetAgent(tx.Context(), first.Credential.Version, changed)
	})
	if err != nil {
		t.Fatal(err)
	}
	err = f.store.WithinTransaction(context.Background(), func(tx ports.TxPorts) error {
		p, e := f.manager.Prepare(tx.Context(), tx, a, q)
		if e != core.ErrVersionConflict || p != nil {
			t.Fatal("credential/Manifest drift accepted", e)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestAgentBindingConcurrentProposalsHaveOneWinner(t *testing.T) {
	f := newBindingsFixture(t)
	a := f.authority(t, model.Manifest{})
	q := f.request(t, f.fields, f.agent, true)
	first := f.prepare(t, a, q)
	fields := q.Signed.Manifest.Fields()
	fields.Agent.AgentID = "other-agent"
	key := bindingPrivate(67)
	fields.Agent.Key = testBindingKey(key)
	second := f.prepare(t, a, f.request(t, fields, key, true))
	start := make(chan struct{})
	out := make(chan error, 2)
	var wg sync.WaitGroup
	for _, p := range []*app.BindingPreparation{first, second} {
		wg.Go(func() {
			<-start
			out <- f.store.WithinTransaction(context.Background(), func(tx ports.TxPorts) error { _, e := f.manager.Apply(tx.Context(), tx, a, p); return e })
		})
	}
	close(start)
	wg.Wait()
	close(out)
	winners := 0
	for err := range out {
		if err == nil {
			winners++
		} else if err != core.ErrTransactionInUse && err != core.ErrVersionConflict && err != core.ErrInvalidTransition {
			t.Fatal(err)
		}
	}
	if winners != 1 {
		t.Fatal("unexpected winners", winners)
	}
}

func TestAgentBindingPossessionNeverBecomesAnAPIPermission(t *testing.T) {
	f := newBindingsFixture(t)
	a := f.authority(t, model.Manifest{})
	q := f.request(t, f.fields, f.agent, true)
	f.apply(t, a, f.prepare(t, a, q))
	opts := authapp.AuthenticationOptions{InstanceID: f.fields.Scope.Wallet.InstanceID, NodeRole: core.RoleLocal}
	auth, err := authapp.NewAuthenticators(f.store, f.identityCodec, f.signatures, opts)
	if err != nil {
		t.Fatal(err)
	}
	principal, err := auth.VerifyAgentRequest(context.Background(), q.Possession)
	if err != nil {
		t.Fatal(err)
	}
	authorizer, err := authapp.NewAPIAuthorizer(f.store, opts)
	if err != nil {
		t.Fatal(err)
	}
	for _, action := range []identity.APIAction{identity.ActionWalletRead, identity.ActionTransactionPrepare, identity.ActionTransactionConfirm, identity.ActionAgentEnroll, identity.ActionAgentRevoke, identity.ActionPolicyWrite, identity.APIAction("agent.binding")} {
		if err := authorizer.Authorize(context.Background(), principal, action, q.Possession.Message.Header.Resource); err != core.ErrAuthorizationDenied {
			t.Fatal("possession proof gained API authority", action, err)
		}
	}
}
