//go:build linux || darwin

package keyruntime

import (
	"context"
	"crypto/ed25519"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/bip39mnemonic"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	identityadapter "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/localhd"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/sqlite"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/wallet"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	policy "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/policy"
	secret "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	walletmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"github.com/crazycat-QAQ/agent-wallet/walletd/tests/policyvectors"
)

type policyFixture struct {
	s         *PolicyActivations
	r         *KeyRuntime
	store     *sqlite.Store
	options   sqlite.Options
	rotation  *rotationFixture
	manifests *canonicalcbor.PolicyManifestCodec
	bodies    *canonicalcbor.PolicyActivationCodec
	fields    policy.ManifestFields
	password  secret.SecretBytes
	agent     ed25519.PrivateKey
	lease     secret.WalletUnlockLease
}

func newPolicyFixture(t *testing.T, real bool) *policyFixture {
	t.Helper()
	ctx := context.Background()
	r, store, req, initial, opts := deviceRuntimeFixtureWithOptions(t, real, core.RoleLocal)
	lease := unsealRuntime(t, r, req.Password)
	access, e := NewWalletCreationRuntime(r, r.identity.cipher)
	expect(t, e, nil)
	creator, e := wallet.NewLocalHDCandidates(access, bip39mnemonic.Generator{}, bip39mnemonic.Importer{}, localhd.RootDeriver{})
	expect(t, e, nil)
	candidate, e := creator.ImportMnemonic(ctx, walletmodel.LocalHDCandidateRequest{InstanceID: testInstance, CreationID: "policy-wallet", Lease: lease, Password: req.Password}, testSecret(t, "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"), nil)
	expect(t, e, nil)
	// Only the test fixture promotes metadata; the production wallet activation
	// and backup gates are outside this test. The root/WDK/seed are real encrypted data.
	expect(t, store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		w, e := tx.Wallets().Get(tx.Context(), candidate.Wallet.Ref)
		if e != nil {
			return e
		}
		for _, state := range []core.WalletState{core.WalletBackupReady, core.WalletCommitting, core.WalletActive} {
			old := w.Version
			w.Version++
			w.State = state
			w.UpdatedAt = time.Now().UTC()
			if e = tx.Wallets().CompareAndSet(tx.Context(), old, w); e != nil {
				return e
			}
		}
		return nil
	}), nil)
	grant, e := r.WalletLocker().Unlock(ctx, candidate.Wallet.Ref, secret.UnlockRequest{Password: req.Password, Policy: secret.UnlockPolicy{Purposes: []secret.SecretPurpose{secret.PurposeSeed}}})
	expect(t, e, nil)
	m, e := canonicalcbor.NewPolicyManifestCodec()
	expect(t, e, nil)
	sig, e := identityadapter.NewPolicySignatures(m)
	expect(t, e, nil)
	b, e := canonicalcbor.NewPolicyActivationCodec()
	expect(t, e, nil)
	service, e := NewPolicyActivationService(r, m, sig, b)
	expect(t, e, nil)
	rot, e := NewCredentialRotationService(r)
	expect(t, e, nil)
	f := &policyFixture{s: service, r: r, store: store, options: opts, manifests: m, bodies: b, password: req.Password, agent: authenticationPrivate(t, 52), lease: grant, rotation: &rotationFixture{s: rot, r: r, store: store, options: opts, password: req.Password, owner: authenticationPrivate(t, 51), initial: initial}}
	f.fields = policyvectors.Load(t)[0].Fields(t)
	f.fields.Scope = policy.Scope{Environment: "test", Wallet: candidate.Wallet.Ref, KeyRef: candidate.Creation.Binding.KeyRef}
	f.fields.OwnerKeyID = publicCredential(f.rotation.owner).KeyID
	f.fields.Agent.AgentID = "policy-agent"
	f.fields.Agent.Key = publicCredential(f.agent)
	f.fields.NotBefore = identity.MessageTime(time.Now().Add(-time.Minute).UnixMilli())
	f.fields.ExpiresAt = identity.MessageTime(time.Now().Add(time.Hour).UnixMilli())
	return f
}
func (f *policyFixture) request(t *testing.T, id string, fields policy.ManifestFields, key ed25519.PrivateKey, proof bool) policy.ActivationRequest {
	t.Helper()
	m, e := policy.NewManifest(fields)
	expect(t, e, nil)
	hash, e := f.manifests.HashManifest(m)
	expect(t, e, nil)
	q := policy.ActivationRequest{OperationID: core.OperationID(id), Signed: policy.SignedManifest{Manifest: m, Signature: identity.MessageSignature(ed25519.Sign(f.rotation.owner, hash[:]))}}
	if proof {
		now := time.Now().UTC()
		p, e := policy.AgentBindingProofMessage(m, hash, identity.MessageTime(now.UnixMilli()), identity.MessageTime(now.Add(5*time.Minute).UnixMilli()))
		expect(t, e, nil)
		h, e := f.s.codec.HashAgentRequest(p)
		expect(t, e, nil)
		q.Possession = identity.SignedAgentRequest{Message: p, Signature: identity.MessageSignature(ed25519.Sign(key, h[:]))}
	}
	_, body, e := f.s.engine.RequestBody(q.OperationID, q.Signed, q.Possession)
	expect(t, e, nil)
	q.Authorization = f.rotation.command(t, id, "policy.write.v1", body, identity.MessageResource{Kind: identity.ResourceWallet, InstanceID: fields.Scope.Wallet.InstanceID, WalletID: fields.Scope.Wallet.WalletID})
	return q
}
func (f *policyFixture) next(t *testing.T) policy.ManifestFields {
	t.Helper()
	var current policy.Record
	expect(t, f.store.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
		var e error
		current, e = tx.Policies().GetCurrent(tx.Context(), f.fields.Scope.Wallet)
		return e
	}), nil)
	fields := current.Signed.Manifest.Fields()
	fields.PolicyVersion++
	fields.PreviousPolicyHash = current.Hash
	return fields
}
func (f *policyFixture) resolve(t *testing.T, id string, q policy.ActivationRequest) policy.ActivationResolutionRequest {
	t.Helper()
	body := policy.ActivationResolutionBody{Scope: q.Signed.Manifest.Fields().Scope, OperationID: core.OperationID(id), TargetOperationID: q.OperationID, TargetBodyHash: q.Authorization.Message.Header.BodyHash}
	hash, e := f.bodies.HashPolicyActivationResolution(body)
	expect(t, e, nil)
	return policy.ActivationResolutionRequest{Body: body, Authorization: f.rotation.command(t, id, "policy.activation.resolve.v1", hash, identity.MessageResource{Kind: identity.ResourceWallet, InstanceID: body.Scope.Wallet.InstanceID, WalletID: body.Scope.Wallet.WalletID})}
}
func (f *policyFixture) assertLeaseRevoked(t *testing.T, lease secret.WalletUnlockLease) {
	t.Helper()
	h, e := f.r.Wallets().Open(context.Background(), lease.Ref, lease)
	if e == nil {
		h.Destroy()
		t.Fatal("old wallet lease survived policy activation")
	}
}

func TestPolicyActivationPersistsAndReplaysWithoutRevokingNewLease(t *testing.T) {
	f := newPolicyFixture(t, true)
	ctx := context.Background()
	var before walletmodel.LocalHDRootRecord
	expect(t, f.store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		var e error
		before, e = tx.LocalHD().GetRoot(tx.Context(), f.fields.Scope.Wallet)
		return e
	}), nil)
	q := f.request(t, "activate-policy-1", f.fields, f.agent, true)
	result, e := f.s.Activate(ctx, q)
	expect(t, e, nil)
	if !result.Changed || result.BindingChange != policy.BindingEnroll || result.PolicyVersion != 1 || result.CredentialVersion != 1 || result.BindingVersion != 1 || result.WalletState != core.WalletLocked {
		t.Fatal("wrong activation", result)
	}
	f.assertLeaseRevoked(t, f.lease)
	var active identity.AgentCredential
	expect(t, f.store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		r, e := tx.Policies().GetCurrent(c, f.fields.Scope.Wallet)
		if e != nil {
			return e
		}
		if r.Hash != result.ManifestHash || r.Ref().Version != 1 {
			t.Fatal("wrong head")
		}
		receipt, e := tx.Policies().GetActivation(c, result.Ref)
		if e != nil {
			return e
		}
		if receipt.Result != result {
			t.Fatal("wrong receipt")
		}
		if e = f.s.verifyCommitted(c, tx, receipt); e != nil {
			return e
		}
		root, e := tx.LocalHD().GetRoot(c, f.fields.Scope.Wallet)
		if e != nil {
			return e
		}
		if root != before {
			t.Fatal("policy changed root ownership")
		}
		active, e = tx.Identity().GetActiveAgent(c, f.fields.Scope.Wallet)
		return e
	}), nil)
	// Explicit Owner resume is a separate lifecycle operation. The
	// policy activator deliberately leaves a changed Agent's wallet LOCKED.
	expect(t, f.store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		w, e := tx.Wallets().Get(tx.Context(), f.fields.Scope.Wallet)
		if e != nil {
			return e
		}
		v := w.Version
		w.State = core.WalletActive
		w.Version++
		w.UpdatedAt = time.Now().UTC()
		return tx.Wallets().CompareAndSet(tx.Context(), v, w)
	}), nil)
	grant, e := f.r.WalletLocker().Unlock(ctx, f.fields.Scope.Wallet, secret.UnlockRequest{Password: f.password, Policy: secret.UnlockPolicy{Purposes: []secret.SecretPurpose{secret.PurposeSeed}}})
	expect(t, e, nil)
	again, e := f.s.Activate(ctx, q)
	expect(t, e, nil)
	if again != result {
		t.Fatal("retry changed result")
	}
	handle, e := f.r.Wallets().Open(ctx, grant.Ref, grant)
	expect(t, e, nil)
	handle.Destroy()
	// Another Owner operation setting the same content is a recorded no-op.
	noChange := f.request(t, "same-policy", f.fields, f.agent, false)
	unchanged, e := f.s.Activate(ctx, noChange)
	expect(t, e, nil)
	if unchanged.Changed || unchanged.BindingChange != policy.BindingKeep || unchanged.CredentialRecordVersion != active.Version {
		t.Fatal("no-op mutated binding")
	}
	fields := f.next(t)
	fields.Rules.TransactionCount--
	q = f.request(t, "policy-limit-update", fields, f.agent, false)
	updated, e := f.s.Activate(ctx, q)
	expect(t, e, nil)
	if updated.PolicyVersion != 2 || updated.BindingChange != policy.BindingKeep {
		t.Fatal("rules update changed identity")
	}
	f.assertLeaseRevoked(t, grant)
	newAgent := authenticationPrivate(t, 66)
	fields = f.next(t)
	fields.Agent.AgentID = "replacement-agent"
	fields.Agent.Key = publicCredential(newAgent)
	fields.Agent.CredentialVersion = 1
	fields.Agent.BindingVersion = 2
	q = f.request(t, "replace-policy-agent", fields, newAgent, true)
	replaced, e := f.s.Activate(ctx, q)
	expect(t, e, nil)
	if replaced.BindingChange != policy.BindingReplace || replaced.PolicyVersion != 3 {
		t.Fatal(replaced)
	}
	expect(t, f.store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		old, e := tx.Identity().GetAgent(tx.Context(), active.Ref)
		if e != nil {
			return e
		}
		if old.Status != identity.CredentialRevoked {
			t.Fatal("old Agent not revoked")
		}
		return nil
	}), nil)
}

func TestPolicyActivationRejectsForkRollbackScopeAndBadProof(t *testing.T) {
	f := newPolicyFixture(t, true)
	ctx := context.Background()
	q := f.request(t, "first-policy", f.fields, f.agent, true)
	_, e := f.s.Activate(ctx, q)
	expect(t, e, nil)
	for _, kind := range []string{"same-version-fork", "skipped-version", "wrong-previous", "wrong-key-ref", "missing-agent-proof", "bad-Owner-signature", "wrong-command-body"} {
		t.Run(kind, func(t *testing.T) {
			fields := f.next(t)
			proof := false
			switch kind {
			case "same-version-fork":
				fields = f.fields
				fields.Rules.TransactionCount--
			case "skipped-version":
				fields.PolicyVersion++
			case "wrong-previous":
				fields.PreviousPolicyHash[0] ^= 1
			case "wrong-key-ref":
				fields.Scope.KeyRef = "unowned-key"
			case "missing-agent-proof":
				fields.Agent.Key = publicCredential(authenticationPrivate(t, 77))
				fields.Agent.CredentialVersion++
				fields.Agent.BindingVersion++
			}
			bad := f.request(t, "reject-"+kind, fields, f.agent, proof)
			if kind == "bad-Owner-signature" {
				bad.Authorization.Signature[0] ^= 1
			}
			if kind == "wrong-command-body" {
				bad.Authorization.Message.Header.BodyHash[0] ^= 1
			}
			out, e := f.s.Activate(ctx, bad)
			if e == nil || out != (policy.ActivationResult{}) {
				t.Fatal("invalid activation accepted", out, e)
			}
		})
	}
	fields := f.next(t)
	good := f.request(t, "advance-policy", fields, f.agent, false)
	_, e = f.s.Activate(ctx, good)
	expect(t, e, nil)
	old := f.request(t, "rollback-policy", f.fields, f.agent, false)
	out, e := f.s.Activate(ctx, old)
	if e == nil || out != (policy.ActivationResult{}) {
		t.Fatal("rollback accepted")
	}
}

func TestPolicyManagedWalletRejectsLegacyIndependentAgentRotation(t *testing.T) {
	f := newPolicyFixture(t, true)
	q := f.request(t, "managed-policy", f.fields, f.agent, true)
	_, e := f.s.Activate(context.Background(), q)
	expect(t, e, nil)
	var current identity.AgentCredential
	expect(t, f.store.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
		var e error
		current, e = tx.Identity().GetActiveAgent(tx.Context(), f.fields.Scope.Wallet)
		return e
	}), nil)
	key := authenticationPrivate(t, 89)
	body := identity.AgentRotationBody{Wallet: current.Ref.Wallet, OperationID: "legacy-managed-rotation", AgentID: current.Ref.AgentID, ExpectedCredentialVersion: current.Ref.CredentialVersion, ExpectedRecordVersion: current.Version, ExpectedBindingVersion: current.BindingVersion, PublicKey: publicCredential(key).PublicKey, Scopes: current.Scopes}
	h, e := f.rotation.s.bodies.HashAgentRotationBody(body)
	expect(t, e, nil)
	owner := f.rotation.command(t, string(body.OperationID), "agent.rotate.v1", h, identity.MessageResource{Kind: identity.ResourceWallet, InstanceID: body.Wallet.InstanceID, WalletID: body.Wallet.WalletID})
	header := owner.Message.Header
	header.Domain = identity.DomainAgentRequest
	header.KeyID = publicCredential(key).KeyID
	header.CredentialVersion = core.StateVersion(body.ExpectedCredentialVersion + 1)
	proof := identity.SignedAgentRequest{Message: identity.AgentRequest{Header: header, AgentID: body.AgentID, Replay: identity.SessionReplay{MessageID: owner.Message.MessageID, SessionID: identity.RotationPossessionSession, Sequence: 1, IssuedAt: owner.Message.IssuedAt, Expiry: owner.Message.Expiry}, Request: owner.Message.Request}}
	h, e = f.s.codec.HashAgentRequest(proof.Message)
	expect(t, e, nil)
	proof.Signature = identity.MessageSignature(ed25519.Sign(key, h[:]))
	result, e := f.rotation.s.RotateAgent(context.Background(), identity.AgentRotationRequest{Body: body, Authorization: owner, NewAgentProof: proof})
	expect(t, e, core.ErrAuthorizationDenied)
	if result != (identity.CredentialRotationResult{}) {
		t.Fatal("bypass returned result")
	}
	expect(t, f.store.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
		after, e := tx.Identity().GetActiveAgent(tx.Context(), current.Ref.Wallet)
		if e == nil && !reflect.DeepEqual(after, current) {
			t.Fatal("legacy path changed policy-managed identity")
		}
		return e
	}), nil)
}

func assertNoPolicyCommit(t *testing.T, f *policyFixture, q policy.ActivationRequest) {
	t.Helper()
	expect(t, f.store.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
		c := tx.Context()
		_, e := tx.Policies().GetCurrent(c, f.fields.Scope.Wallet)
		if !errors.Is(e, core.ErrNotFound) {
			t.Fatal("failed policy persisted", e)
		}
		_, e = tx.Policies().GetActivation(c, core.OperationRef{Scope: core.OperationScope{InstanceID: f.fields.Scope.Wallet.InstanceID, WalletID: f.fields.Scope.Wallet.WalletID}, OperationID: q.OperationID})
		if !errors.Is(e, core.ErrNotFound) {
			t.Fatal("failed receipt persisted", e)
		}
		_, e = tx.Identity().GetActiveAgent(c, f.fields.Scope.Wallet)
		if !errors.Is(e, core.ErrNotFound) {
			t.Fatal("failed Agent persisted", e)
		}
		return nil
	}), nil)
}

func TestPolicyRejectsCredentialCASDriftEvenWhenPublicBindingIsUnchanged(t *testing.T) {
	f := newPolicyFixture(t, true)
	q := f.request(t, "policy-cas-source", f.fields, f.agent, true)
	_, e := f.s.Activate(context.Background(), q)
	expect(t, e, nil)
	expect(t, f.store.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
		a, e := tx.Identity().GetActiveAgent(tx.Context(), f.fields.Scope.Wallet)
		if e != nil {
			return e
		}
		old := a.Version
		a.Version++
		a.UpdatedAt = time.Now().UTC()
		return tx.Identity().CompareAndSetAgent(tx.Context(), old, a)
	}), nil)
	fields := f.next(t)
	fields.Rules.TransactionCount--
	next := f.request(t, "reject-cas-drift", fields, f.agent, false)
	out, e := f.s.Activate(context.Background(), next)
	expect(t, e, core.ErrVersionConflict)
	if out != (policy.ActivationResult{}) {
		t.Fatal("drift produced output")
	}
	_, e = f.s.Resolve(context.Background(), f.resolve(t, "reject-drift-resolution", q))
	expect(t, e, core.ErrVersionConflict)
}
