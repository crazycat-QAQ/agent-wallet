//go:build linux || darwin

package composition

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"testing"
	"time"

	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/peertls"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/address"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/policy"
	peer "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

func TestMPCAddressAllocationWithPolicyOffline(t *testing.T) {
	f, q := protectedTask(t)
	c := storage.PeerAdmission(context.Background())
	a, b := nodesFor(f)
	if err := creationEndpoint(t, f, a, b, nil).Run(c, q.ID); err != nil {
		t.Fatal(err)
	}
	id, _ := canonical.New()
	pc, _ := canonical.NewPeeringCodec()
	server, e := peertls.Start(c, "127.0.0.1:0", f.b.provider, pc, id)
	if e != nil {
		t.Fatal(e)
	}
	defer server.Close(context.Background())
	caller, e := peertls.NewClient(map[string]string{"policy": "https://" + server.Address()}, f.a.provider, pc, id)
	if e != nil {
		t.Fatal(e)
	}
	if e = f.a.provider.(interface{ InstallPeerCaller(peer.Caller) error }).InstallPeerCaller(caller); e != nil {
		t.Fatal(e)
	}
	raw, _, _ := mpcManifest(t, f, q.Wallet, 1, policy.ManifestHash{})
	codec, _ := canonical.NewPolicyManifestCodec()
	manifest, e := codec.DecodeSignedManifest(raw)
	if e != nil {
		t.Fatal(e)
	}
	fields := manifest.Manifest.Fields()
	fields.Agent.Scopes = []string{"address.derive"}
	raw, pop, firstPolicyHash := signMPCManifest(t, fields, 44, time.Now().Add(-time.Second), time.Now().Add(3*time.Minute))
	if code, _, out := installMPCPolicy(t, f, f.pair, q.Wallet, 1, raw, pop, "install-for-address"); code != 200 {
		t.Fatal(code, string(out))
	}
	if e = f.a.provider.(taskHost).TaskParticipant().EnsurePolicyCurrent(c, f.pair, q.Wallet.WalletID, "policy"); e != nil {
		t.Fatal(e)
	}
	if e = server.Close(c); e != nil {
		t.Fatal(e)
	}
	v, _, _ := storedCandidate(t, f.a, q)
	cmd, proof := makeUnlock(t, f.a, q, v.ConfigID, 120, "address-unlock", testWalletPassword(f.a))
	wire, e := pc.EncodePeerCommand(cmd)
	if e != nil {
		t.Fatal(e)
	}
	if code, out := f.a.call(t, f.a.client, "POST", "/v1/admin/peer-control", wire, proof, ""); code != 200 {
		t.Fatal(code, string(out))
	}
	dc, _ := canonical.NewAddressDerivationCodec()
	ref := core.WalletRef{InstanceID: f.a.f.cfg.InstanceID, WalletID: q.Wallet.WalletID}
	body := address.DeriveBody{Environment: q.Pair.Environment, Wallet: ref, Selection: fields.Rules.EVM[0].Selection, OperationID: "offline-derive"}
	raw, e = dc.EncodeDerivation(body)
	if e != nil {
		t.Fatal(e)
	}
	digest, _ := dc.HashDerivation(body)
	agent := (&managementFixture{cfg: f.a.f, id: id}).agentProof(t, identity.ActionAddressDerive, string(body.OperationID), ref, digest)
	agent.Message.AgentID = fields.Agent.AgentID
	hash, _ := id.HashAgentRequest(agent.Message)
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{44}, 32))
	defer clear(key)
	agent.Signature = identity.MessageSignature(ed25519.Sign(key, hash[:]))
	signed, _ := id.EncodeSignedAgentRequest(agent)
	content, _ := json.Marshal(map[string][]byte{"body": raw, "proof": signed})
	endpoint := "/v1/wallets/" + string(ref.WalletID) + "/addresses:derive"
	bad := agent
	bad.Signature[0] ^= 1
	badProof, _ := id.EncodeSignedAgentRequest(bad)
	wrong, _ := json.Marshal(map[string][]byte{"body": raw, "proof": badProof})
	if code, _ := f.a.send(t, f.a.agent, "POST", endpoint, wrong, nil, nil); code == 200 {
		t.Fatal("forged agent derived an address")
	}
	foreign := body
	foreign.Selection.Chain.Reference = "919191"
	otherBody, _ := dc.EncodeDerivation(foreign)
	otherHash, _ := dc.HashDerivation(foreign)
	unapproved := agent
	unapproved.Message.Header.BodyHash = otherHash
	signedHash, _ := id.HashAgentRequest(unapproved.Message)
	unapproved.Signature = identity.MessageSignature(ed25519.Sign(key, signedHash[:]))
	foreignProof, _ := id.EncodeSignedAgentRequest(unapproved)
	wrong, _ = json.Marshal(map[string][]byte{"body": otherBody, "proof": foreignProof})
	if code, _ := f.a.send(t, f.a.agent, "POST", endpoint, wrong, nil, nil); code == 200 {
		t.Fatal("unapproved chain allocated")
	}
	var first address.DeriveResult
	for i := 0; i < 2; i++ {
		code, out := f.a.send(t, f.a.agent, "POST", "/v1/wallets/"+string(ref.WalletID)+"/addresses:derive", content, nil, nil)
		var got address.DeriveResult
		if code != 200 || json.Unmarshal(out, &got) != nil || got.Path != "m/0/0" || got.Address == "" {
			t.Fatal("offline derive", code, string(out))
		}
		if i == 1 && first != got {
			t.Fatal("duplicate changed allocation")
		}
		first = got
	}
	if e = f.a.s.WithinTransaction(c, func(tx storage.TxPorts) error {
		rec, e := tx.Addresses().GetByOperation(tx.Context(), ref.InstanceID, body.OperationID)
		if e == nil && rec.ConfigID != v.ConfigID {
			return core.ErrScopeMismatch
		}
		return e
	}); e != nil {
		t.Fatal(e)
	}
	// An exact replay still requires the live policy once the revocation reaches A.
	again, e := peertls.Start(c, server.Address(), f.b.provider, pc, id)
	if e != nil {
		t.Fatal(e)
	}
	defer again.Close(context.Background())
	fields.PolicyVersion = 2
	fields.PreviousPolicyHash = firstPolicyHash
	fields.Agent.Status = identity.CredentialRevoked
	revoked, _, _ := signMPCManifest(t, fields, 44, time.Now().Add(-time.Second), time.Now().Add(3*time.Minute))
	if code, _, raw := installMPCPolicy(t, f, f.pair, q.Wallet, 2, revoked, nil, "revoke-address"); code != 200 {
		t.Fatal(code, string(raw))
	}
	if e = f.a.provider.(taskHost).TaskParticipant().EnsurePolicyCurrent(c, f.pair, q.Wallet.WalletID, "policy"); e != nil {
		t.Fatal(e)
	}
	if code, _ := f.a.send(t, f.a.agent, "POST", endpoint, content, nil, nil); code == 200 {
		t.Fatal("revoked agent replay exposed address")
	}
}

func TestMPCDiscoveryRequiresObservedHead(t *testing.T) {
	f, q := protectedTask(t)
	c := storage.PeerAdmission(context.Background())
	a, b := nodesFor(f)
	if err := creationEndpoint(t, f, a, b, nil).Run(c, q.ID); err != nil {
		t.Fatal(err)
	}
	id, _ := canonical.New()
	pc, _ := canonical.NewPeeringCodec()
	server, e := peertls.Start(c, "127.0.0.1:0", f.b.provider, pc, id)
	if e != nil {
		t.Fatal(e)
	}
	defer server.Close(context.Background())
	caller, e := peertls.NewClient(map[string]string{"policy": "https://" + server.Address()}, f.a.provider, pc, id)
	if e != nil {
		t.Fatal(e)
	}
	if e = f.a.provider.(interface{ InstallPeerCaller(peer.Caller) error }).InstallPeerCaller(caller); e != nil {
		t.Fatal(e)
	}
	raw, _, _ := mpcManifest(t, f, q.Wallet, 1, policy.ManifestHash{})
	codec, _ := canonical.NewPolicyManifestCodec()
	manifest, e := codec.DecodeSignedManifest(raw)
	if e != nil {
		t.Fatal(e)
	}
	fields := manifest.Manifest.Fields()
	fields.Agent.Scopes = []string{"wallet.read"}
	raw, pop, _ := signMPCManifest(t, fields, 44, time.Now().Add(-time.Second), time.Now().Add(3*time.Minute))
	if code, _, out := installMPCPolicy(t, f, f.pair, q.Wallet, 1, raw, pop, "install-for-address"); code != 200 {
		t.Fatal(code, string(out))
	}
	if _, err := f.a.localNode.management.Discover(c, fields.Agent.Key.PublicKey); !errors.Is(err, core.ErrPolicySyncPending) {
		t.Fatal("pending B synchronization", err)
	}
	if e = f.a.provider.(taskHost).TaskParticipant().EnsurePolicyCurrent(c, f.pair, q.Wallet.WalletID, "policy"); e != nil {
		t.Fatal(e)
	}

	wallets, err := f.a.localNode.management.Discover(c, fields.Agent.Key.PublicKey)
	if err != nil || len(wallets) != 1 || wallets[0].ID != string(q.Wallet.WalletID) {
		t.Fatal(wallets, err)
	}
	ref := fields.Scope.Wallet
	participant := f.a.provider.(taskHost).TaskParticipant()
	last, _ := participant.PeerWalletLease(c, ref, "")
	if last.ObservedAt <= 0 {
		t.Fatal("missing lease observation", last)
	}
	if err = server.Close(c); err != nil {
		t.Fatal(err)
	}
	if err = f.a.provider.(taskHost).TaskParticipant().EnsurePolicyCurrent(c, f.pair, q.Wallet.WalletID, "policy"); err == nil {
		t.Fatal("offline B")
	}
	if _, err = f.a.localNode.management.Discover(c, fields.Agent.Key.PublicKey); !errors.Is(err, core.ErrPolicySyncPending) {
		t.Fatal("reported stale head", err)
	}
	var pending *core.PolicySyncPending
	if !errors.As(err, &pending) || pending.LastVersion != 1 || pending.LastVerifiedAt <= 0 || pending.LastPeerLeaseAt != last.ObservedAt || pending.Reason != "PEER_HEAD_UNVERIFIED" {
		t.Fatal("pending policy history", err, pending)
	}
	unknown, _ := participant.PeerWalletLease(c, ref, "")
	if unknown.Wallet != "UNKNOWN" || unknown.LastVerifiedAt != last.ObservedAt {
		t.Fatal("offline lease history", unknown)
	}

}
