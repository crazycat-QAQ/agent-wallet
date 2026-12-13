//go:build linux || darwin

package auth

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/gob"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/sqlite"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"reflect"
	"testing"
	"time"
)

type authenticationFixture struct {
	s                  *Authenticators
	store              *sqlite.Store
	options            sqlite.Options
	owner, agent, peer ed25519.PrivateKey
	agentCredential    identitymodel.AgentCredential
	deviceCredential   identitymodel.DeviceCredential
	genesis            identitymodel.MessageDigest
	time               time.Time
}

func authenticationPrivate(t *testing.T, marker byte) ed25519.PrivateKey {
	t.Helper()
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{marker}, 32))
	t.Cleanup(func() { clear(key) })
	return key
}

func publicCredential(key ed25519.PrivateKey) identitymodel.CredentialKey {
	public := identitymodel.IdentityPublicKey(key[32:])
	return identitymodel.CredentialKey{PublicKey: public, KeyID: identitymodel.IdentityKeyID(public)}
}

func newAuthenticationFixture(t *testing.T) *authenticationFixture {
	t.Helper()
	return newAuthenticationFixtureForRole(t, domaincore.RoleLocal, nil)
}

func newAuthenticationFixtureForRole(t *testing.T, role domaincore.NodeRole, scopes []string) *authenticationFixture {
	t.Helper()
	store, opts, codec, signatures, genesis, at := publicAuthenticationStore(t, role)
	mode, peerRole := domaincore.WalletLocalHD, domaincore.RolePolicy
	if role == domaincore.RolePolicy {
		mode, peerRole = domaincore.WalletMPC2of2, domaincore.RoleLocal
	}
	seedServiceWallet(t, store, walletRef("a"), mode)
	seedServiceWallet(t, store, walletRef("b"), mode)
	if scopes == nil {
		scopes = []string{"transaction.confirm", "wallet.read"}
	}
	f := &authenticationFixture{store: store, options: opts, owner: authenticationPrivate(t, 51), agent: authenticationPrivate(t, 52), peer: authenticationPrivate(t, 53), genesis: genesis, time: time.Date(2026, 10, 19, 12, 0, 0, 0, time.UTC)}
	record := domaincore.RecordVersion{Version: 1, CreatedAt: at, UpdatedAt: at}
	f.agentCredential = identitymodel.AgentCredential{Ref: identitymodel.AgentCredentialRef{Wallet: walletRef("a"), AgentID: "agent-a", CredentialVersion: 1}, BindingVersion: 1, Key: publicCredential(f.agent), Scopes: scopes, Status: identitymodel.CredentialActive, RecordVersion: record}
	peerKey := publicCredential(f.peer)
	f.deviceCredential = identitymodel.DeviceCredential{Ref: identitymodel.DeviceCredentialRef{DeviceSubjectRef: identitymodel.DeviceSubjectRef{InstanceID: testInstance, DeviceID: hex.EncodeToString(peerKey.KeyID[:])}, CredentialVersion: 1}, SubjectInstanceID: "peer-instance", NodeRole: peerRole, Key: peerKey, Status: identitymodel.CredentialActive, RecordVersion: record}
	expect(t, store.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error {
		if e := tx.Identity().CreateAgent(tx.Context(), f.agentCredential); e != nil {
			return e
		}
		return tx.Identity().CreateDevice(tx.Context(), f.deviceCredential)
	}), nil)
	var err error
	f.s, err = NewAuthenticators(store, codec, signatures, AuthenticationOptions{InstanceID: testInstance, NodeRole: role})
	expect(t, err, nil)
	f.s.now = func() time.Time { return f.time }
	return f
}

func (f *authenticationFixture) header(kind identitymodel.MessageDomain, key identitymodel.CredentialKey, wallet bool) identitymodel.MessageHeader {
	resource := identitymodel.MessageResource{Kind: identitymodel.ResourceInstance, InstanceID: testInstance}
	if wallet {
		resource.Kind = identitymodel.ResourceWallet
		resource.WalletID = "a"
	}
	return identitymodel.MessageHeader{APIVersion: 1, Domain: kind, Environment: "test", Resource: resource, Algorithm: identitymodel.AlgorithmEd25519, KeyID: key.KeyID, CredentialVersion: 1, BodyType: "wallet.read.v1", BodyHash: identitymodel.MessageDigest{1}}
}

func (f *authenticationFixture) agentProof(t *testing.T) identitymodel.SignedAgentRequest {
	m := identitymodel.SignedAgentRequest{Message: identitymodel.AgentRequest{Header: f.header(identitymodel.DomainAgentRequest, f.agentCredential.Key, true), AgentID: f.agentCredential.Ref.AgentID, Replay: identitymodel.SessionReplay{MessageID: "agent-message", SessionID: "session-a", Sequence: 1, IssuedAt: identitymodel.MessageTime(f.time.Add(-time.Second).UnixMilli()), Expiry: identitymodel.MessageTime(f.time.Add(time.Minute).UnixMilli())}, Request: identitymodel.RequestBinding{RequestID: "request-agent", IdempotencyKey: "retry-agent"}}}
	f.signAgent(t, &m, f.agent)
	return m
}

func (f *authenticationFixture) signAgent(t *testing.T, m *identitymodel.SignedAgentRequest, key ed25519.PrivateKey) {
	t.Helper()
	hash, e := f.s.codec.HashAgentRequest(m.Message)
	expect(t, e, nil)
	m.Signature = identitymodel.MessageSignature(ed25519.Sign(key, hash[:]))
}

func (f *authenticationFixture) ownerProof(t *testing.T) identitymodel.SignedOwnerCommand {
	m := identitymodel.SignedOwnerCommand{Message: identitymodel.OwnerCommand{Header: f.header(identitymodel.DomainOwnerCommand, publicCredential(f.owner), false), MessageID: "owner-message", Request: identitymodel.RequestBinding{RequestID: "request-owner", IdempotencyKey: "retry-owner"}, CommandSequence: 2, PreviousCommandHash: f.genesis, IssuedAt: identitymodel.MessageTime(f.time.Add(-time.Second).UnixMilli()), Expiry: identitymodel.MessageTime(f.time.Add(time.Minute).UnixMilli())}}
	m.Message.Header.BodyType = "owner.rotate.v1"
	hash, e := f.s.codec.HashOwnerCommand(m.Message)
	expect(t, e, nil)
	m.Signature = identitymodel.MessageSignature(ed25519.Sign(f.owner, hash[:]))
	return m
}

func (f *authenticationFixture) recoveryProof(t *testing.T) identitymodel.SignedRecoveryCommand {
	owner := f.ownerProof(t)
	m := identitymodel.SignedRecoveryCommand{Message: identitymodel.RecoveryCommand(owner.Message)}
	m.Message.Header.Domain = identitymodel.DomainRecoveryCommand
	m.Message.Header.BodyType = "recovery.start.v1"
	m.Message.Header.Resource.Kind = identitymodel.ResourceWallet
	m.Message.Header.Resource.WalletID = "a"
	hash, e := f.s.codec.HashRecoveryCommand(m.Message)
	expect(t, e, nil)
	m.Signature = identitymodel.MessageSignature(ed25519.Sign(f.owner, hash[:]))
	return m
}

func (f *authenticationFixture) peerProof(t *testing.T) identitymodel.SignedPeerEnvelope {
	m := identitymodel.SignedPeerEnvelope{Message: identitymodel.PeerEnvelope{Header: f.header(identitymodel.DomainPeerEnvelope, f.deviceCredential.Key, false), SenderInstanceID: f.deviceCredential.SubjectInstanceID, SenderDeviceID: f.deviceCredential.Ref.DeviceID, SenderRole: f.deviceCredential.NodeRole, Replay: identitymodel.SessionReplay{MessageID: "peer-message", SessionID: "peer-session", Sequence: 1, IssuedAt: identitymodel.MessageTime(f.time.Add(-time.Second).UnixMilli()), Expiry: identitymodel.MessageTime(f.time.Add(time.Minute).UnixMilli())}, Request: identitymodel.RequestBinding{RequestID: "request-peer", IdempotencyKey: "retry-peer"}}}
	m.Message.Header.BodyType = "pairing.claim.v1"
	f.signPeer(t, &m)
	return m
}

func (f *authenticationFixture) signPeer(t *testing.T, m *identitymodel.SignedPeerEnvelope) {
	t.Helper()
	hash, e := f.s.codec.HashPeerEnvelope(m.Message)
	expect(t, e, nil)
	m.Signature = identitymodel.MessageSignature(ed25519.Sign(f.peer, hash[:]))
}

func noPrincipal(t *testing.T, p identitymodel.PrincipalContext, err, want error) {
	t.Helper()
	expect(t, err, want)
	if p != nil {
		t.Fatal("failed authentication returned principal")
	}
}

func TestAuthenticatorsReturnBoundImmutablePrincipals(t *testing.T) {
	f := newAuthenticationFixture(t)
	ctx := context.Background()
	a, o, r, d := f.agentProof(t), f.ownerProof(t), f.recoveryProof(t), f.peerProof(t)
	for _, test := range []struct {
		name    string
		call    func() (identitymodel.PrincipalContext, error)
		kind    identitymodel.PrincipalType
		id      string
		header  identitymodel.MessageHeader
		request identitymodel.RequestBinding
		subject domaincore.InstanceID
		role    domaincore.NodeRole
	}{
		{"agent", func() (identitymodel.PrincipalContext, error) { return f.s.VerifyAgentRequest(ctx, a) }, identitymodel.PrincipalAgent, "agent-a", a.Message.Header, a.Message.Request, testInstance, ""},
		{"owner", func() (identitymodel.PrincipalContext, error) { return f.s.VerifyOwnerCommand(ctx, o) }, identitymodel.PrincipalOwner, string(testInstance), o.Message.Header, o.Message.Request, testInstance, ""},
		{"recovery", func() (identitymodel.PrincipalContext, error) { return f.s.VerifyRecoveryCommand(ctx, r) }, identitymodel.PrincipalOwner, string(testInstance), r.Message.Header, r.Message.Request, testInstance, ""},
		{"peer", func() (identitymodel.PrincipalContext, error) { return f.s.VerifyPeerEnvelope(ctx, d) }, identitymodel.PrincipalDevice, f.deviceCredential.Ref.DeviceID, d.Message.Header, d.Message.Request, "peer-instance", domaincore.RolePolicy},
	} {
		t.Run(test.name, func(t *testing.T) {
			p, e := test.call()
			expect(t, e, nil)
			if p.PrincipalType() != test.kind || p.PrincipalID() != test.id || p.RegistryInstanceID() != testInstance || p.SubjectInstanceID() != test.subject || p.Resource() != test.header.Resource || p.KeyID() != test.header.KeyID || p.MessageDomain() != test.header.Domain || p.BodyType() != test.header.BodyType || p.BodyHash() != test.header.BodyHash || p.RequestBinding() != test.request || p.CredentialVersion() != 1 || p.CredentialRecordVersion() != 1 || p.DeviceRole() != test.role || p.SigningHash() == (identitymodel.MessageDigest{}) || p.ProofHash() == (identitymodel.MessageDigest{}) || p.ProofHash() == p.SigningHash() {
				t.Fatal("principal not bound to verified proof")
			}
			if test.kind == identitymodel.PrincipalAgent {
				if !reflect.DeepEqual(p.Scopes(), f.agentCredential.Scopes) || p.BindingVersion() != 1 {
					t.Fatal("client scopes used")
				}
				scopes := p.Scopes()
				scopes[0] = "owner.rotate"
				if p.Scopes()[0] != "transaction.confirm" {
					t.Fatal("mutable scopes")
				}
			} else if len(p.Scopes()) != 0 || p.BindingVersion() != 0 {
				t.Fatal("invented Owner/Peer permissions")
			}
			key := p.KeyID()
			key[0] ^= 1
			if key == p.KeyID() {
				t.Fatal("mutable key ID")
			}
			resource := p.Resource()
			resource.InstanceID = "changed"
			if p.Resource() == resource {
				t.Fatal("mutable resource")
			}
			if _, e = json.Marshal(struct {
				P identitymodel.PrincipalContext
			}{p}); !errors.Is(e, domaincore.ErrPrincipalEncoding) {
				t.Fatal("principal encoded as claims")
			}
			var b bytes.Buffer
			if e = gob.NewEncoder(&b).Encode(p); e == nil {
				t.Fatal("principal gob encoded")
			}
			concrete := reflect.TypeOf(p).Elem()
			for i := range concrete.NumField() {
				if concrete.Field(i).IsExported() {
					t.Fatal("public mutable principal field")
				}
			}
		})
	}
	// Authentication is read-only; replay consumption is the next item.
	first, e := f.s.VerifyAgentRequest(ctx, a)
	expect(t, e, nil)
	second, e := f.s.VerifyAgentRequest(ctx, a)
	expect(t, e, nil)
	if first.ProofHash() != second.ProofHash() {
		t.Fatal("unstable exact proof identity")
	}
}

func TestAgentAuthenticationRejectsUnregisteredOrMismatchedClaims(t *testing.T) {
	for _, kind := range []string{"unknown-agent", "wrong-key-id", "wrong-version", "other-wallet", "other-instance", "other-environment", "tampered-body", "tampered-signature", "bad-domain"} {
		t.Run(kind, func(t *testing.T) {
			f := newAuthenticationFixture(t)
			m := f.agentProof(t)
			resign := true
			switch kind {
			case "unknown-agent":
				m.Message.AgentID = "impostor"
			case "wrong-key-id":
				m.Message.Header.KeyID[0] ^= 1
			case "wrong-version":
				m.Message.Header.CredentialVersion = 2
			case "other-wallet":
				m.Message.Header.Resource.WalletID = "b"
			case "other-instance":
				m.Message.Header.Resource.InstanceID = "other"
			case "other-environment":
				m.Message.Header.Environment = "other"
			case "tampered-body":
				m.Message.Header.BodyHash[0] ^= 1
				resign = false
			case "tampered-signature":
				m.Signature[0] ^= 1
				resign = false
			case "bad-domain":
				m.Message.Header.Domain = identitymodel.DomainOwnerCommand
				resign = false
			}
			if resign {
				f.signAgent(t, &m, f.agent)
			}
			p, e := f.s.VerifyAgentRequest(context.Background(), m)
			noPrincipal(t, p, e, domaincore.ErrAuthenticationFailed)
		})
	}
}

func TestAuthenticationStatusVersionsAndRoleIsolation(t *testing.T) {
	for _, status := range []identitymodel.CredentialStatus{identitymodel.CredentialSuspended, identitymodel.CredentialRevoked} {
		t.Run(string(status), func(t *testing.T) {
			f := newAuthenticationFixture(t)
			m := f.agentProof(t)
			expect(t, f.store.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error {
				v := f.agentCredential
				v.Status = status
				v.Version++
				v.UpdatedAt = v.UpdatedAt.Add(time.Nanosecond)
				return tx.Identity().CompareAndSetAgent(tx.Context(), 1, v)
			}), nil)
			p, e := f.s.VerifyAgentRequest(context.Background(), m)
			noPrincipal(t, p, e, domaincore.ErrAuthenticationFailed)
		})
	}
	f := newAuthenticationFixture(t)
	ctx := context.Background()
	// BodyType is a signed claim; it cannot turn an Agent into Owner or grant
	// an action. Route/body/API authorization must additionally check it later.
	a := f.agentProof(t)
	a.Message.Header.BodyType = "owner.rotate.v1"
	f.signAgent(t, &a, f.agent)
	p, e := f.s.VerifyAgentRequest(ctx, a)
	expect(t, e, nil)
	if p.PrincipalType() != identitymodel.PrincipalAgent || !reflect.DeepEqual(p.Scopes(), f.agentCredential.Scopes) {
		t.Fatal("Agent elevated via body type")
	}
	r := f.recoveryProof(t)
	r.Signature = f.ownerProof(t).Signature
	p, e = f.s.VerifyRecoveryCommand(ctx, r)
	noPrincipal(t, p, e, domaincore.ErrAuthenticationFailed)
	peer := f.peerProof(t)
	for _, mutate := range []func(*identitymodel.PeerEnvelope){func(m *identitymodel.PeerEnvelope) { m.SenderRole = domaincore.RoleLocal }, func(m *identitymodel.PeerEnvelope) { m.SenderInstanceID = "another-peer" }, func(m *identitymodel.PeerEnvelope) { m.SenderDeviceID = "another-device" }} {
		m := peer
		mutate(&m.Message)
		f.signPeer(t, &m)
		p, e = f.s.VerifyPeerEnvelope(ctx, m)
		noPrincipal(t, p, e, domaincore.ErrAuthenticationFailed)
	}
	expect(t, f.store.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
		v, e := tx.Instances().Get(tx.Context(), testInstance)
		if e != nil {
			return e
		}
		old := v.Version
		v.Version++
		v.OwnerPublicKeyVersion = 2
		v.UpdatedAt = v.UpdatedAt.Add(time.Nanosecond)
		return tx.Instances().CompareAndSet(tx.Context(), old, v)
	}), nil)
	p, e = f.s.VerifyOwnerCommand(ctx, f.ownerProof(t))
	noPrincipal(t, p, e, domaincore.ErrAuthenticationFailed)
}

func TestAuthenticationWindowsAndZeroValues(t *testing.T) {
	for _, kind := range []string{"expired", "exact-expiry", "future", "long-window", "clock-unavailable"} {
		t.Run(kind, func(t *testing.T) {
			f := newAuthenticationFixture(t)
			m := f.agentProof(t)
			want := error(domaincore.ErrAuthenticationFailed)
			switch kind {
			case "expired":
				m.Message.Replay.IssuedAt -= 3600000
				m.Message.Replay.Expiry -= 3600000
				want = domaincore.ErrAuthenticationExpired
			case "exact-expiry":
				f.time = time.UnixMilli(int64(m.Message.Replay.Expiry))
				want = domaincore.ErrAuthenticationExpired
			case "future":
				m.Message.Replay.IssuedAt = identitymodel.MessageTime(f.time.Add(31 * time.Second).UnixMilli())
				m.Message.Replay.Expiry = m.Message.Replay.IssuedAt + 60000
			case "long-window":
				m.Message.Replay.Expiry = m.Message.Replay.IssuedAt + 900001
			case "clock-unavailable":
				f.s.now = func() time.Time { return time.Time{} }
				want = domaincore.ErrAuthenticationUnavailable
			}
			f.signAgent(t, &m, f.agent)
			p, e := f.s.VerifyAgentRequest(context.Background(), m)
			noPrincipal(t, p, e, want)
		})
	}
	f := newAuthenticationFixture(t)
	var nilService *Authenticators
	for _, s := range []*Authenticators{nilService, {}} {
		p, e := s.VerifyAgentRequest(context.Background(), f.agentProof(t))
		noPrincipal(t, p, e, domaincore.ErrAuthenticationUnavailable)
	}
	p, e := f.s.VerifyAgentRequest(nil, f.agentProof(t))
	noPrincipal(t, p, e, domaincore.ErrInvalidArgument)
	p, e = f.s.VerifyAgentRequest(context.Background(), identitymodel.SignedAgentRequest{})
	noPrincipal(t, p, e, domaincore.ErrAuthenticationFailed)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	p, e = f.s.VerifyAgentRequest(ctx, f.agentProof(t))
	noPrincipal(t, p, e, context.Canceled)
	m := f.agentProof(t)
	m.Message.Replay.IssuedAt = identitymodel.MessageTime(f.time.Add(30 * time.Second).UnixMilli())
	m.Message.Replay.Expiry = m.Message.Replay.IssuedAt + 60000
	f.signAgent(t, &m, f.agent)
	_, e = f.s.VerifyAgentRequest(context.Background(), m)
	expect(t, e, nil)
}
