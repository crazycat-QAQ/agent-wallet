//go:build linux || darwin

package keyruntime

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/sqlite"
	requestauth "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/auth"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"testing"
	"time"
)

type rotationFixture struct {
	s               *CredentialRotations
	r               *KeyRuntime
	store           *sqlite.Store
	options         sqlite.Options
	password        secretmodel.SecretBytes
	owner, agent    ed25519.PrivateKey
	initial         identitymodel.InstanceIdentityInitResult
	agentCredential identitymodel.AgentCredential
}

func newRotationFixture(t *testing.T) *rotationFixture {
	t.Helper()
	return newRotationFixtureFor(t, false)
}

func newRotationFixtureFor(t *testing.T, real bool) *rotationFixture {
	t.Helper()
	r, store, req, initial, opts := deviceRuntimeFixtureWithOptions(t, real, domaincore.RoleLocal)
	s, e := NewCredentialRotationService(r)
	expect(t, e, nil)
	f := &rotationFixture{options: opts, s: s, r: r, store: store, password: req.Password, owner: authenticationPrivate(t, 51), agent: authenticationPrivate(t, 52), initial: initial}
	seedServiceWallet(t, store, walletRef("a"), domaincore.WalletLocalHD)
	at := time.Now().UTC()
	f.agentCredential = identitymodel.AgentCredential{Ref: identitymodel.AgentCredentialRef{Wallet: walletRef("a"), AgentID: "agent-a", CredentialVersion: 1}, BindingVersion: 1, Key: publicCredential(f.agent), Scopes: []string{"wallet.read"}, Status: identitymodel.CredentialActive, RecordVersion: domaincore.RecordVersion{Version: 1, CreatedAt: at, UpdatedAt: at}}
	expect(t, store.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error { return tx.Identity().CreateAgent(tx.Context(), f.agentCredential) }), nil)
	return f
}

func (f *rotationFixture) command(t *testing.T, id string, body identitymodel.BodyType, hash identitymodel.MessageDigest, target identitymodel.MessageResource) identitymodel.SignedOwnerCommand {
	t.Helper()
	var head identitymodel.CommandChainHead
	var owner identitymodel.OwnerCredential
	expect(t, f.store.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error {
		var e error
		head, e = tx.Replay().GetOwnerHead(tx.Context(), testInstance)
		if e != nil {
			return e
		}
		owner, e = tx.Identity().GetActiveOwner(tx.Context(), testInstance)
		return e
	}), nil)
	now := time.Now().UTC()
	m := identitymodel.SignedOwnerCommand{Message: identitymodel.OwnerCommand{Header: identitymodel.MessageHeader{APIVersion: 1, Domain: identitymodel.DomainOwnerCommand, Environment: "test", Resource: target, Algorithm: identitymodel.AlgorithmEd25519, KeyID: owner.Key.KeyID, CredentialVersion: domaincore.StateVersion(owner.Ref.CredentialVersion), BodyType: body, BodyHash: hash}, MessageID: "proof-" + id, Request: identitymodel.RequestBinding{RequestID: id, IdempotencyKey: "key-" + id}, CommandSequence: head.Sequence + 1, PreviousCommandHash: head.CommandHash, IssuedAt: identitymodel.MessageTime(now.UnixMilli()), Expiry: identitymodel.MessageTime(now.Add(5 * time.Minute).UnixMilli())}}
	h, e := f.s.codec.HashOwnerCommand(m.Message)
	expect(t, e, nil)
	m.Signature = identitymodel.MessageSignature(ed25519.Sign(f.owner, h[:]))
	return m
}

func (f *rotationFixture) ownerRequest(t *testing.T, id string, next ed25519.PrivateKey) identitymodel.OwnerRotationRequest {
	t.Helper()
	var current identitymodel.OwnerCredential
	expect(t, f.store.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error {
		var e error
		current, e = tx.Identity().GetActiveOwner(tx.Context(), testInstance)
		return e
	}), nil)
	b := identitymodel.OwnerRotationBody{InstanceID: testInstance, OperationID: domaincore.OperationID(id), ExpectedCredentialVersion: current.Ref.CredentialVersion, ExpectedRecordVersion: current.Version, PublicKey: publicCredential(next).PublicKey}
	h, e := f.s.bodies.HashOwnerRotationBody(b)
	expect(t, e, nil)
	q := identitymodel.OwnerRotationRequest{Body: b, Authorization: f.command(t, id, "owner.rotate.v1", h, authorizationTarget(identitymodel.ResourceInstance, ""))}
	q.NewOwnerProof.Message = q.Authorization.Message
	q.NewOwnerProof.Message.Header.KeyID = publicCredential(next).KeyID
	q.NewOwnerProof.Message.Header.CredentialVersion = domaincore.StateVersion(b.ExpectedCredentialVersion + 1)
	h, e = f.s.codec.HashOwnerCommand(q.NewOwnerProof.Message)
	expect(t, e, nil)
	q.NewOwnerProof.Signature = identitymodel.MessageSignature(ed25519.Sign(next, h[:]))
	return q
}

func (f *rotationFixture) agentRequest(t *testing.T, id string, next ed25519.PrivateKey) identitymodel.AgentRotationRequest {
	return f.agentRequestWithScopes(t, id, next, []string{"transaction.prepare", "wallet.read"})
}

func (f *rotationFixture) agentRequestWithScopes(t *testing.T, id string, next ed25519.PrivateKey, scopes []string) identitymodel.AgentRotationRequest {
	t.Helper()
	var current identitymodel.AgentCredential
	expect(t, f.store.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error {
		var e error
		current, e = tx.Identity().GetActiveAgent(tx.Context(), walletRef("a"))
		return e
	}), nil)
	b := identitymodel.AgentRotationBody{Wallet: walletRef("a"), OperationID: domaincore.OperationID(id), AgentID: current.Ref.AgentID, ExpectedCredentialVersion: current.Ref.CredentialVersion, ExpectedRecordVersion: current.Version, ExpectedBindingVersion: current.BindingVersion, PublicKey: publicCredential(next).PublicKey, Scopes: scopes}
	h, e := f.s.bodies.HashAgentRotationBody(b)
	expect(t, e, nil)
	q := identitymodel.AgentRotationRequest{Body: b, Authorization: f.command(t, id, "agent.rotate.v1", h, authorizationTarget(identitymodel.ResourceWallet, "a"))}
	o := q.Authorization.Message
	header := o.Header
	header.Domain = identitymodel.DomainAgentRequest
	header.KeyID = publicCredential(next).KeyID
	header.CredentialVersion = domaincore.StateVersion(b.ExpectedCredentialVersion + 1)
	q.NewAgentProof.Message = identitymodel.AgentRequest{Header: header, AgentID: b.AgentID, Replay: identitymodel.SessionReplay{MessageID: o.MessageID, SessionID: identitymodel.RotationPossessionSession, Sequence: 1, IssuedAt: o.IssuedAt, Expiry: o.Expiry}, Request: o.Request}
	h, e = f.s.codec.HashAgentRequest(q.NewAgentProof.Message)
	expect(t, e, nil)
	q.NewAgentProof.Signature = identitymodel.MessageSignature(ed25519.Sign(next, h[:]))
	return q
}

func (f *rotationFixture) deviceRequest(t *testing.T, id string) identitymodel.DeviceRotationRequest {
	t.Helper()
	stable := hex.EncodeToString(f.initial.Identity.DeviceKeyID[:])
	var current identitymodel.DeviceCredential
	expect(t, f.store.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error {
		var e error
		current, e = tx.Identity().GetActiveDevice(tx.Context(), identitymodel.DeviceSubjectRef{InstanceID: testInstance, DeviceID: stable})
		return e
	}), nil)
	b := identitymodel.DeviceRotationBody{InstanceID: testInstance, OperationID: domaincore.OperationID(id), DeviceID: stable, ExpectedCredentialVersion: current.Ref.CredentialVersion, ExpectedRecordVersion: current.Version}
	h, e := f.s.bodies.HashDeviceRotationBody(b)
	expect(t, e, nil)
	return identitymodel.DeviceRotationRequest{Body: b, Authorization: f.command(t, id, "device.rotate.v1", h, authorizationTarget(identitymodel.ResourceInstance, "")), Password: f.password}
}

func (f *rotationFixture) resolveRequest(t *testing.T, id string, target identitymodel.CredentialRotationRef, kind identitymodel.PrincipalType, hash identitymodel.MessageDigest) identitymodel.RotationResolutionRequest {
	t.Helper()
	b := identitymodel.RotationResolutionBody{InstanceID: testInstance, OperationID: domaincore.OperationID(id), Target: target, Kind: kind, BodyHash: hash}
	h, e := f.s.bodies.HashRotationResolutionBody(b)
	expect(t, e, nil)
	return identitymodel.RotationResolutionRequest{Body: b, Authorization: f.command(t, id, "credential.rotation.resolve.v1", h, authorizationTarget(identitymodel.ResourceInstance, ""))}
}

func zeroRotation(t *testing.T, r identitymodel.CredentialRotationResult, e error) {
	t.Helper()
	if e == nil || r != (identitymodel.CredentialRotationResult{}) {
		t.Fatalf("failed rotation returned a result: %v", e)
	}
}

func TestCredentialOwnerRotationContinuesChainAndUnseals(t *testing.T) {
	f := newRotationFixture(t)
	ctx := context.Background()
	lease := unsealRuntime(t, f.r, f.password)
	oldHandle := openDevice(t, f.r, lease)
	next := authenticationPrivate(t, 61)
	q := f.ownerRequest(t, "owner-one", next)
	result, e := f.s.RotateOwner(ctx, q)
	expect(t, e, nil)
	if !result.Applied || result.CredentialVersion != 2 || result.KeyID != publicCredential(next).KeyID {
		t.Fatal("wrong Owner rotation result")
	}
	signed, e := oldHandle.SignPeerEnvelope(ctx, deviceMessage(oldHandle.Identity()))
	noDeviceSignature(t, signed, e)
	oldHandle.Destroy()
	f.owner = next
	newLease := unsealRuntime(t, f.r, f.password)
	handle := openDevice(t, f.r, newLease)
	_, e = handle.SignPeerEnvelope(ctx, deviceMessage(handle.Identity()))
	expect(t, e, nil)
	handle.Destroy()
	expect(t, f.store.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
		h, e := tx.Replay().GetOwnerHead(tx.Context(), testInstance)
		if e != nil {
			return e
		}
		if h.Sequence != 2 || h.CredentialVersion != 1 {
			t.Fatal("rotation reset chain or lost old signer")
		}
		original, e := tx.InstanceIdentity().GetIdentity(tx.Context(), testInstance)
		if e != nil {
			return e
		}
		if original != f.initial.Identity {
			t.Fatal("rotation overwrote bootstrap receipt")
		}
		return nil
	}), nil)
	// The revoked old Owner cannot authenticate an ordinary retry.
	retry, e := f.s.RotateOwner(ctx, q)
	zeroRotation(t, retry, e)
	resolution := f.resolveRequest(t, "resolve-one", result.Ref, identitymodel.PrincipalOwner, q.Authorization.Message.Header.BodyHash)
	resolved, e := f.s.Resolve(ctx, resolution)
	expect(t, e, nil)
	if resolved != result {
		t.Fatal("current Owner could not reconcile original result")
	}
	third := authenticationPrivate(t, 62)
	q2 := f.ownerRequest(t, "owner-two", third)
	r2, e := f.s.RotateOwner(ctx, q2)
	expect(t, e, nil)
	if r2.CredentialVersion != 3 {
		t.Fatal("second Owner rotation did not advance")
	}
	f.owner = third
	lease = unsealRuntime(t, f.r, f.password)
	h := openDevice(t, f.r, lease)
	_, e = h.SignPeerEnvelope(ctx, deviceMessage(h.Identity()))
	expect(t, e, nil)
	h.Destroy()
	// Protected init retry cannot restore the first Owner after rotation.
	initializer := identityInitializer(t, f.store, true)
	oldInit := identityInitRequest(t, initializer)
	_, e = initializer.Initialize(ctx, oldInit)
	expect(t, e, domaincore.ErrInvalidTransition)
}

func TestCredentialDeviceRotationChangesEncryptedSeedAndKeepsDeviceID(t *testing.T) {
	f := newRotationFixture(t)
	ctx := context.Background()
	lease := unsealRuntime(t, f.r, f.password)
	old := openDevice(t, f.r, lease)
	oldInfo := old.Identity()
	q := f.deviceRequest(t, "device-one")
	result, e := f.s.RotateDevice(ctx, q)
	expect(t, e, nil)
	if result.CredentialVersion != 2 || result.KeyID == oldInfo.KeyID {
		t.Fatal("Device did not change identity key")
	}
	signed, e := old.SignPeerEnvelope(ctx, deviceMessage(oldInfo))
	noDeviceSignature(t, signed, e)
	old.Destroy()
	lease = unsealRuntime(t, f.r, f.password)
	current := openDevice(t, f.r, lease)
	info := current.Identity()
	if info.CredentialVersion != 2 || info.KeyID != result.KeyID || info.DeviceID() != oldInfo.DeviceID() {
		t.Fatal("DeviceID changed or runtime selected old key")
	}
	signed, e = current.SignPeerEnvelope(ctx, deviceMessage(info))
	expect(t, e, nil)
	expect(t, f.s.signatures.VerifyPeerEnvelope(ctx, info.PublicKey, signed), nil)
	current.Destroy()
	// A committed exact retry only returns the original result; no password or
	// new entropy is needed and the old generation is not recreated.
	q.Password = secretmodel.SecretBytes{}
	retry, e := f.s.RotateDevice(ctx, q)
	expect(t, e, nil)
	if retry != result {
		t.Fatal("Device retry generated another key")
	}
	expect(t, f.store.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
		r, e := tx.Rotations().Get(tx.Context(), result.Ref)
		if e != nil {
			return e
		}
		if r.SecretRef != identitymodel.DeviceRotationSecret(testInstance, 2) {
			t.Fatal("wrong candidate secret scope")
		}
		owner, e := tx.Identity().GetActiveOwner(tx.Context(), testInstance)
		if e != nil {
			return e
		}
		return requestauth.VerifyCredentialRotationRecord(tx.Context(), r, owner.Key.PublicKey, f.s.codec, f.s.bodies, f.s.signatures, f.s.deviceSignatures)
	}), nil)
	q2 := f.deviceRequest(t, "device-two")
	r2, e := f.s.RotateDevice(ctx, q2)
	expect(t, e, nil)
	if r2.CredentialVersion != 3 || r2.KeyID == result.KeyID {
		t.Fatal("Device repeated old key")
	}
	lease = unsealRuntime(t, f.r, f.password)
	h := openDevice(t, f.r, lease)
	if h.Identity().CredentialVersion != 3 {
		t.Fatal("runtime failed to follow Device history")
	}
	h.Destroy()
}

func TestCredentialAgentRotationRequiresOwnerAndNewKeyPossession(t *testing.T) {
	f := newRotationFixture(t)
	next := authenticationPrivate(t, 63)
	q := f.agentRequest(t, "agent-one", next)
	bad := q
	bad.NewAgentProof.Signature[0] ^= 1
	r, e := f.s.RotateAgent(context.Background(), bad)
	zeroRotation(t, r, e)
	r, e = f.s.RotateAgent(context.Background(), q)
	expect(t, e, nil)
	if r.CredentialVersion != 2 || r.BindingVersion != 2 {
		t.Fatal("Agent versions not advanced")
	}
	retry, e := f.s.RotateAgent(context.Background(), q)
	expect(t, e, nil)
	if retry != r {
		t.Fatal("Agent retry changed result")
	}
	expect(t, f.store.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error {
		c := tx.Context()
		old, e := tx.Identity().GetAgent(c, f.agentCredential.Ref)
		if e != nil {
			return e
		}
		if old.Status != identitymodel.CredentialRevoked {
			t.Fatal("old Agent still active")
		}
		now, e := tx.Identity().GetActiveAgent(c, walletRef("a"))
		if e != nil {
			return e
		}
		if now.Ref.CredentialVersion != 2 || now.Key.KeyID != r.KeyID || len(now.Scopes) != 2 {
			t.Fatal("Agent authorization not committed")
		}
		saved, e := tx.Rotations().Get(c, r.Ref)
		if e != nil {
			return e
		}
		saved.AgentBody.Scopes[0] = "mutated"
		again, e := tx.Rotations().Get(c, r.Ref)
		if e != nil {
			return e
		}
		if again.AgentBody.Scopes[0] == "mutated" {
			t.Fatal("storage scope buffer aliased")
		}
		return nil
	}), nil)
}
