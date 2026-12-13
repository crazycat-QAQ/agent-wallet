package pairing

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"testing"
	"time"

	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	crypt "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	base "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	peer "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	policy "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/policy"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"github.com/crazycat-QAQ/agent-wallet/walletd/tests/policyvectors"
)

type policyTimeTx struct {
	storage.TxPorts
	peers    storage.PeeringRepository
	identity storage.IdentityRepository
}

func (t policyTimeTx) Peering() storage.PeeringRepository   { return t.peers }
func (t policyTimeTx) Identity() storage.IdentityRepository { return t.identity }

type policyTimePeers struct {
	storage.PeeringRepository
	wallet peer.SignedRecord
}

func (p policyTimePeers) Get(_ context.Context, _ core.InstanceID, k peer.Kind, _ string) (peer.SignedRecord, error) {
	if k == peer.WalletBinding {
		return p.wallet, nil
	}
	if k == peer.InstanceBinding {
		return peer.SignedRecord{Body: peer.Record{State: "ACTIVE"}}, nil
	}
	return peer.SignedRecord{}, core.ErrNotFound
}
func (p policyTimePeers) History(context.Context, core.InstanceID, peer.Kind, string) ([]peer.SignedRecord, error) {
	return nil, core.ErrNotFound
}

type policyTimeOwners struct {
	storage.IdentityRepository
	current, past identity.OwnerCredential
}

func (o policyTimeOwners) GetActiveOwner(context.Context, core.InstanceID) (identity.OwnerCredential, error) {
	return o.current, nil
}
func (o policyTimeOwners) GetOwner(_ context.Context, ref identity.OwnerCredentialRef) (identity.OwnerCredential, error) {
	if ref == o.past.Ref {
		return o.past, nil
	}
	return identity.OwnerCredential{}, core.ErrNotFound
}

func TestDraftPolicyScopeUsesActiveLocalAndOriginalAuthority(t *testing.T) {
	now := time.Now()
	ref := core.WalletRef{InstanceID: "A2", WalletID: "W1"}
	s := &Sessions{d: SessionDependencies{Instance: ref.InstanceID, Environment: "test", Role: core.RoleLocal, Now: func() time.Time { return now }}}
	b := base.WalletPeerBinding{Environment: "test", WalletID: ref.WalletID, KeyRef: "K1", Devices: base.Devices{Local: base.Device{Instance: "A2"}}, ExpiresAt: identity.MessageTime(now.Add(time.Hour).UnixMilli())}
	scope := func(origin core.InstanceID, state string) (policy.Scope, error) {
		payload, err := json.Marshal(walletState{Binding: b, AuthorityInstance: origin})
		if err != nil {
			t.Fatal(err)
		}
		tx := policyTimeTx{peers: policyTimePeers{wallet: peer.SignedRecord{Body: peer.Record{State: state, PairingID: "pair", Payload: payload}}}}
		return s.DraftPolicyScope(context.Background(), tx, ref)
	}
	want := policy.Scope{Environment: "test", Wallet: core.WalletRef{InstanceID: "A", WalletID: "W1"}, KeyRef: "K1"}
	if got, err := scope("A", "ACTIVE"); err != nil || got != want {
		t.Fatal("recovered scope", got, err)
	}
	want.Wallet = ref
	if got, err := scope("", "ACTIVE"); err != nil || got != want {
		t.Fatal("first-generation binding", got, err)
	}
	if _, err := scope("A", "PENDING"); err == nil {
		t.Fatal("pending binding authorized a draft")
	}
	b.Devices.Local.Instance = "other"
	if _, err := scope("A", "ACTIVE"); err == nil {
		t.Fatal("another endpoint authorized a draft")
	}
}

// Time and historical-owner checks use real canonical bytes and Ed25519
// signatures. The small read-only repository supplies only already-bound
// metadata; no Principal, replay permit or signing gate is fabricated.
func TestPolicyHistoryCopyDoesNotReactivateExpiredManifestOrOwner(t *testing.T) {
	now := time.Date(2026, 11, 7, 0, 0, 0, 0, time.UTC)
	owner := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{43}, 32))
	defer clear(owner)
	agent := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{44}, 32))
	defer clear(agent)
	public := func(key ed25519.PrivateKey) identity.CredentialKey {
		pub := identity.IdentityPublicKey(key[32:])
		return identity.CredentialKey{PublicKey: pub, KeyID: identity.IdentityKeyID(pub)}
	}
	device := func(instance core.InstanceID, role core.NodeRole, key identity.CredentialKey) base.Device {
		return base.Device{Instance: instance, DeviceID: string(instance) + "-device", Role: role, Key: key, CredentialVersion: 1}
	}
	b := base.WalletPeerBinding{Environment: "test", WalletID: "history-wallet", KeyRef: "history-key", Devices: base.Devices{Local: device("local-a", core.RoleLocal, public(owner)), Policy: device("policy-b", core.RolePolicy, public(agent))}, LocalPartyID: "party-a", PolicyPartyID: "party-b", ParticipantSet: [2]string{"party-a", "party-b"}, ProtocolID: base.ProtocolCMP, Threshold: 1, Version: 1, IssuedAt: identity.MessageTime(now.Add(-2 * time.Hour).UnixMilli()), ExpiresAt: identity.MessageTime(now.Add(time.Hour).UnixMilli())}
	b.InstanceBindingHash[0] = 1
	payload, _ := json.Marshal(walletState{Binding: b, AuthorityInstance: "local-a"})
	peers := policyTimePeers{wallet: peer.SignedRecord{Body: peer.Record{State: "ACTIVE", PairingID: strings.Repeat("a", 64), Payload: payload}}}
	oldOwner := identity.OwnerCredential{Ref: identity.OwnerCredentialRef{InstanceID: "local-a", CredentialVersion: 1}, Key: public(owner), Status: identity.CredentialActive, RecordVersion: core.RecordVersion{Version: 1, CreatedAt: now.Add(-2 * time.Hour), UpdatedAt: now.Add(-2 * time.Hour)}}
	fields := policyvectors.Load(t)[0].Fields(t)
	fields.Scope = policy.Scope{Environment: "test", Wallet: core.WalletRef{InstanceID: "local-a", WalletID: b.WalletID}, KeyRef: b.KeyRef}
	fields.PolicyVersion = 1
	fields.PreviousPolicyHash = policy.ManifestHash{}
	fields.OwnerKeyID = oldOwner.Key.KeyID
	fields.OwnerCredentialVersion = 1
	fields.Agent = policy.AgentBinding{AgentID: "history-agent", Key: public(agent), CredentialVersion: 1, BindingVersion: 1, Status: identity.CredentialActive, Scopes: []string{"wallet.read"}}
	fields.NotBefore = identity.MessageTime(now.Add(-time.Hour).UnixMilli())
	fields.ExpiresAt = identity.MessageTime(now.Add(-10 * time.Minute).UnixMilli())
	codec, _ := canonical.NewPolicyManifestCodec()
	id, _ := canonical.New()
	sig, _ := crypt.New(id)
	policySig, _ := crypt.NewPolicySignatures(codec)
	pairs, _ := canonical.NewPairingCodec()
	pc, _ := canonical.NewPeeringCodec()
	s := &Sessions{d: SessionDependencies{Instance: "local-a", Environment: "test", Role: core.RoleLocal, Policies: codec, PolicySignatures: policySig, Identity: id, Signatures: sig, Codec: pairs, PeerCodec: pc, Now: func() time.Time { return now }}}
	create := func(f policy.ManifestFields) ([]byte, []byte) {
		t.Helper()
		m, e := policy.NewManifest(f)
		if e != nil {
			t.Fatal(e)
		}
		hash, _ := codec.HashManifest(m)
		raw, e := codec.EncodeSignedManifest(policy.SignedManifest{Manifest: m, Signature: identity.MessageSignature(ed25519.Sign(owner, hash[:]))})
		if e != nil {
			t.Fatal(e)
		}
		request, e := policy.AgentBindingProofMessage(m, hash, identity.MessageTime(now.Add(-30*time.Minute).UnixMilli()), identity.MessageTime(now.Add(-20*time.Minute).UnixMilli()))
		if e != nil {
			t.Fatal(e)
		}
		ph, _ := id.HashAgentRequest(request)
		proof, e := id.EncodeSignedAgentRequest(identity.SignedAgentRequest{Message: request, Signature: identity.MessageSignature(ed25519.Sign(agent, ph[:]))})
		if e != nil {
			t.Fatal(e)
		}
		return raw, proof
	}
	raw, proof := create(fields)
	tx := policyTimeTx{peers: peers, identity: policyTimeOwners{current: oldOwner}}
	at := identity.MessageTime(now.Add(-25 * time.Minute).UnixMilli())
	if _, e := s.validatePolicy(context.Background(), tx, peers.wallet.Body.PairingID, b.WalletID, raw, proof, 1, 0, false); e == nil {
		t.Fatal("expired manifest accepted as live install")
	}
	prepared, e := s.validatePolicy(context.Background(), tx, peers.wallet.Body.PairingID, b.WalletID, raw, proof, 1, at, true)
	if e != nil || !prepared.historical {
		t.Fatal("valid historical chain could not be copied", e)
	}
	if _, e = s.validatePolicy(context.Background(), tx, peers.wallet.Body.PairingID, b.WalletID, raw, proof, 1, identity.MessageTime(now.Add(-15*time.Minute).UnixMilli()), true); e == nil {
		t.Fatal("expired possession accepted outside original verification window")
	}
	// A live Manifest signed by a known prior Owner can be retained as history,
	// but it cannot become a current policy after the Owner has rotated.
	fields.ExpiresAt = identity.MessageTime(now.Add(time.Hour).UnixMilli())
	raw, proof = create(fields)
	current := oldOwner
	current.Ref.CredentialVersion = 2
	oldOwner.Status = identity.CredentialRevoked
	tx.identity = policyTimeOwners{current: current, past: oldOwner}
	prepared, e = s.validatePolicy(context.Background(), tx, peers.wallet.Body.PairingID, b.WalletID, raw, proof, 1, at, true)
	if e != nil || !prepared.historical {
		t.Fatal("previous Owner history missing", e)
	}
	if _, e = s.validatePolicy(context.Background(), tx, peers.wallet.Body.PairingID, b.WalletID, raw, proof, 1, at, false); e == nil {
		t.Fatal("previous Owner became live authority")
	}
}
