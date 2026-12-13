//go:build linux || darwin

package composition

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	base "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	policy "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/policy"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"github.com/crazycat-QAQ/agent-wallet/walletd/tests/policyvectors"
	"testing"
	"time"
)

func mpcManifest(t *testing.T, f *peerPairFixture, b base.WalletPeerBinding, version core.StateVersion, previous policy.ManifestHash) ([]byte, []byte, policy.ManifestHash) {
	t.Helper()
	fields := policyvectors.Load(t)[0].Fields(t)
	owner := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{43}, 32))
	defer clear(owner)
	agent := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{44}, 32))
	defer clear(agent)
	pub := identity.IdentityPublicKey(agent[32:])
	now := time.Now()
	fields.Scope = policy.Scope{Environment: f.a.f.cfg.Environment, Wallet: core.WalletRef{InstanceID: f.a.f.cfg.InstanceID, WalletID: b.WalletID}, KeyRef: b.KeyRef}
	fields.OwnerCredentialVersion = 1
	fields.OwnerKeyID = identity.IdentityKeyID(identity.IdentityPublicKey(owner[32:]))
	fields.PolicyVersion = version
	fields.PreviousPolicyHash = previous
	fields.NotBefore = identity.MessageTime(now.Add(-time.Minute).UnixMilli())
	fields.ExpiresAt = identity.MessageTime(now.Add(time.Hour).UnixMilli())
	fields.Rules.TransactionCount += uint64(version)
	fields.Agent = policy.AgentBinding{AgentID: "mpc-agent", Key: identity.CredentialKey{PublicKey: pub, KeyID: identity.IdentityKeyID(pub)}, CredentialVersion: 1, BindingVersion: 1, Status: identity.CredentialActive, Scopes: []string{"transaction.confirm", "transaction.prepare", "wallet.read"}}
	return signMPCManifest(t, fields, 44, now.Add(-time.Second), now.Add(5*time.Minute))
}
func signMPCManifest(t *testing.T, fields policy.ManifestFields, agentSeed byte, issued, expiry time.Time) ([]byte, []byte, policy.ManifestHash) {
	t.Helper()
	owner := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{43}, 32))
	defer clear(owner)
	agent := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{agentSeed}, 32))
	defer clear(agent)
	m, e := policy.NewManifest(fields)
	if e != nil {
		t.Fatal(e)
	}
	c, _ := canonical.NewPolicyManifestCodec()
	hash, e := c.HashManifest(m)
	if e != nil {
		t.Fatal(e)
	}
	signed := policy.SignedManifest{Manifest: m, Signature: identity.MessageSignature(ed25519.Sign(owner, hash[:]))}
	raw, e := c.EncodeSignedManifest(signed)
	if e != nil {
		t.Fatal(e)
	}
	message, e := policy.AgentBindingProofMessage(m, hash, identity.MessageTime(issued.UnixMilli()), identity.MessageTime(expiry.UnixMilli()))
	if e != nil {
		t.Fatal(e)
	}
	id, _ := canonical.New()
	ah, e := id.HashAgentRequest(message)
	if e != nil {
		t.Fatal(e)
	}
	proof := identity.SignedAgentRequest{Message: message, Signature: identity.MessageSignature(ed25519.Sign(agent, ah[:]))}
	proofRaw, e := id.EncodeSignedAgentRequest(proof)
	if e != nil {
		t.Fatal(e)
	}
	return raw, proofRaw, hash
}
func installMPCPolicy(t *testing.T, f *peerPairFixture, pid string, b base.WalletPeerBinding, version core.StateVersion, raw, proof []byte, op string) (int, model.Result, []byte) {
	t.Helper()
	q := model.Command{Action: model.PolicyReserve, Environment: f.a.f.cfg.Environment, Instance: f.a.f.cfg.InstanceID, PairingID: pid, OperationID: core.OperationID(op), WalletID: b.WalletID, Version: version, Payload: raw, Possession: proof}
	code, r, msg := peerOwnerCall(t, f.a, q, identity.ActionPolicyReserve)
	if code != 200 {
		return code, r, msg
	}
	q.Action = model.PolicyInstall
	q.Instance = f.b.f.cfg.InstanceID
	q.Possession, _ = json.Marshal(map[string][]byte{"reservation": r.Receipt, "proof": proof})
	return peerOwnerCall(t, f.b, q, identity.ActionPeerPolicyInstall)
}
func TestPeerPolicyOwnerManifestCopiedExactlyAndVersioned(t *testing.T) {
	f := pairedPeerPair(t)
	b := boundWallet(t, f, "policy-wallet")
	raw, proof, hash := mpcManifest(t, f, b, 1, policy.ManifestHash{})
	if code, _, _ := installMPCPolicy(t, f, f.pair, b, 1, raw, nil, "policy-without-possession"); code == 200 {
		t.Fatal("new agent without possession accepted")
	}
	code, installed, out := installMPCPolicy(t, f, f.pair, b, 1, raw, proof, "policy-install-one")
	if code != 200 {
		t.Fatal(code, string(out))
	}
	q := model.Command{Action: model.PolicySync, Environment: f.a.f.cfg.Environment, Instance: f.a.f.cfg.InstanceID, PairingID: f.pair, OperationID: "policy-sync-one", WalletID: b.WalletID, Version: 1, Profile: "policy"}
	code, synced, out := peerOwnerCall(t, f.a, q, identity.ActionPeerPolicySync)
	if code != 200 || synced.Hash != installed.Hash || !bytes.Equal(synced.Payload, raw) {
		t.Fatal("policy not copied exactly", code, string(out))
	}
	raw2, _, _ := mpcManifest(t, f, b, 2, hash)
	code, installed, out = installMPCPolicy(t, f, f.pair, b, 2, raw2, nil, "policy-install-two")
	if code != 200 {
		t.Fatal(code, string(out))
	}
	q.Version = 2
	q.OperationID = "policy-sync-two"
	code, synced, out = peerOwnerCall(t, f.a, q, identity.ActionPeerPolicySync)
	if code != 200 || synced.Hash != installed.Hash || !bytes.Equal(synced.Payload, raw2) {
		t.Fatal("version two not copied", code, string(out))
	}
	if code, _, _ := installMPCPolicy(t, f, f.pair, b, 1, raw, proof, "policy-rollback"); code == 200 {
		t.Fatal("policy rollback accepted")
	}
	for _, h := range []*pairingHTTP{f.a, f.b} {
		if e := h.s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
			r, e := tx.Peering().Get(tx.Context(), h.f.cfg.InstanceID, model.PolicyRecord, string(b.WalletID))
			if e != nil {
				return e
			}
			var st struct {
				Manifest  []byte
				Authority core.NodeRole
			}
			if json.Unmarshal(r.Body.Payload, &st) != nil || !bytes.Equal(st.Manifest, raw2) || st.Authority != h.f.cfg.NodeRole {
				t.Fatal("wrong policy authority projection")
			}
			w, e := tx.Wallets().Get(tx.Context(), core.WalletRef{InstanceID: h.f.cfg.InstanceID, WalletID: b.WalletID})
			if e != nil {
				return e
			}
			if w.State != core.WalletRecoveryLocked {
				t.Fatal("policy sync activated MPC")
			}
			return nil
		}); e != nil {
			t.Fatal(e)
		}
	}
}

// Agent identity history is derived from immutable signed policy versions, not
// from a caller's "current agent" claims or a fresh/reset credential table.
func TestPeerPolicyAgentRevocationCannotResurrectOldKey(t *testing.T) {
	f := pairedPeerPair(t)
	b := boundWallet(t, f, "policy-lifecycle")
	raw, proof, hash := mpcManifest(t, f, b, 1, policy.ManifestHash{})
	if code, _, out := installMPCPolicy(t, f, f.pair, b, 1, raw, proof, "lifecycle-one"); code != 200 {
		t.Fatal(code, string(out))
	}
	codec, _ := canonical.NewPolicyManifestCodec()
	m, _ := codec.DecodeSignedManifest(raw)
	fields := m.Manifest.Fields()
	for _, step := range []struct {
		version    core.StateVersion
		status     identity.CredentialStatus
		seed       byte
		generation identity.CredentialVersion
		binding    core.StateVersion
	}{
		{2, identity.CredentialSuspended, 44, 1, 1},
		{3, identity.CredentialActive, 44, 1, 1},
		{4, identity.CredentialRevoked, 44, 1, 1},
		{5, identity.CredentialActive, 45, 2, 2},
	} {
		fields.PolicyVersion, fields.PreviousPolicyHash = step.version, hash
		fields.Agent.Status = step.status
		if step.version == 5 {
			// Same revoked generation cannot be revived, even with another valid PoP.
			fields.Agent.Status = identity.CredentialActive
			old, oldProof, _ := signMPCManifest(t, fields, 44, time.Now().Add(-time.Second), time.Now().Add(5*time.Minute))
			if code, _, _ := installMPCPolicy(t, f, f.pair, b, 5, old, oldProof, "lifecycle-resurrect"); code == 200 {
				t.Fatal("revoked key resurrected")
			}
		}
		key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{step.seed}, 32))
		pub := identity.IdentityPublicKey(key[32:])
		clear(key)
		fields.Agent.Key = identity.CredentialKey{PublicKey: pub, KeyID: identity.IdentityKeyID(pub)}
		fields.Agent.CredentialVersion = step.generation
		fields.Agent.BindingVersion = step.binding
		next, nextProof, nextHash := signMPCManifest(t, fields, step.seed, time.Now().Add(-time.Second), time.Now().Add(5*time.Minute))
		if step.version == 3 {
			if code, _, _ := installMPCPolicy(t, f, f.pair, b, step.version, next, nil, "lifecycle-no-resume-proof"); code == 200 {
				t.Fatal("resumed without possession")
			}
		}
		useProof := []byte(nil)
		if step.status == identity.CredentialActive {
			useProof = nextProof
		}
		if code, _, out := installMPCPolicy(t, f, f.pair, b, step.version, next, useProof, fmt.Sprintf("lifecycle-%d", step.version)); code != 200 {
			t.Fatal(step.version, code, string(out))
		}
		hash = nextHash
	}
	// Local catches up through the exact original chain; no version may be skipped.
	for version := core.StateVersion(1); version <= 5; version++ {
		q := model.Command{Action: model.PolicySync, Environment: f.a.f.cfg.Environment, Instance: f.a.f.cfg.InstanceID, PairingID: f.pair, OperationID: core.OperationID(fmt.Sprintf("lifecycle-sync-%d", version)), WalletID: b.WalletID, Version: version, Profile: "policy"}
		if code, _, out := peerOwnerCall(t, f.a, q, identity.ActionPeerPolicySync); code != 200 {
			t.Fatal(version, code, string(out))
		}
	}
}

func TestPolicyOnlyBIsDeliveredOwnerManifest(t *testing.T) {
	f := pairedPeerPair(t)
	w := boundWallet(t, f, "pull-wallet")
	a := f.a.provider.(taskHost).TaskParticipant()
	ctx := context.Background()
	raw1, pop, h1 := mpcManifest(t, f, w, 1, policy.ManifestHash{})
	if code, _, out := installMPCPolicy(t, f, f.pair, w, 1, raw1, pop, "pull-install"); code != 200 {
		t.Fatal(code, string(out))
	}
	raw2, _, _ := mpcManifest(t, f, w, 2, h1)
	if code, _, out := installMPCPolicy(t, f, f.pair, w, 2, raw2, nil, "pull-update"); code != 200 {
		t.Fatal(code, string(out))
	}
	// A has no Owner install/sync command. A missed v1 and catches up in order.
	if e := a.EnsurePolicyCurrent(ctx, f.pair, w.WalletID, "policy"); e != nil {
		t.Fatal(e)
	}
	if e := a.EnsurePolicyCurrent(ctx, f.pair, w.WalletID, "policy"); e != nil {
		t.Fatal("checking unchanged head", e)
	}
	if e := f.a.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		rows, e := tx.Peering().History(tx.Context(), f.a.f.cfg.InstanceID, model.PolicyRecord, string(w.WalletID))
		if e != nil {
			return e
		}
		if len(rows) != 2 {
			t.Fatal("wrong policy history", len(rows))
		}
		var st struct {
			Manifest  []byte
			Authority core.NodeRole
		}
		if json.Unmarshal(rows[1].Body.Payload, &st) != nil || st.Authority != core.RoleLocal || !bytes.Equal(st.Manifest, raw2) {
			t.Fatal("wrong mirror")
		}
		return nil
	}); e != nil {
		t.Fatal(e)
	}
}

func TestMPCPolicyRequiresAReservation(t *testing.T) {
	f := pairedPeerPair(t)
	first, second := boundWallet(t, f, "W1"), boundWallet(t, f, "W2")
	raw, proof, _ := mpcManifest(t, f, first, 1, policy.ManifestHash{})
	q := model.Command{Action: model.PolicyInstall, Environment: f.b.f.cfg.Environment, Instance: f.b.f.cfg.InstanceID, PairingID: f.pair, WalletID: first.WalletID, OperationID: "old-install", Version: 1, Payload: raw, Possession: proof}
	if code, _, _ := peerOwnerCall(t, f.b, q, identity.ActionPeerPolicyInstall); code == 200 {
		t.Fatal("unreserved installation")
	}
	if code, _, out := installMPCPolicy(t, f, f.pair, first, 1, raw, proof, "install-1"); code != 200 {
		t.Fatal(string(out))
	}
	raw, proof, _ = mpcManifest(t, f, second, 1, policy.ManifestHash{})
	if code, _, msg := installMPCPolicy(t, f, f.pair, second, 1, raw, proof, "install-2"); code != 409 || !bytes.Contains(msg, []byte(`"BINDING_CONFLICT"`)) {
		t.Fatalf("expected the existing K1 binding to block W2: %d %s", code, msg)
	}
}

func TestAbortUncommittedAgentReservation(t *testing.T) {
	f := pairedPeerPair(t)
	first, second := boundWallet(t, f, "W1"), boundWallet(t, f, "W2")
	raw, proof, _ := mpcManifest(t, f, first, 1, policy.ManifestHash{})
	q := model.Command{Action: model.PolicyReserve, Environment: f.a.f.cfg.Environment, Instance: f.a.f.cfg.InstanceID, PairingID: f.pair, WalletID: first.WalletID, OperationID: "original-install", Version: 1, Payload: raw, Possession: proof}
	code, r, out := peerOwnerCall(t, f.a, q, identity.ActionPolicyReserve)
	if code != 200 {
		t.Fatal(string(out))
	}
	install := q
	install.Action = model.PolicyInstall
	install.Instance = f.b.f.cfg.InstanceID
	install.Possession, _ = json.Marshal(map[string][]byte{"reservation": r.Receipt, "proof": proof})
	q.Possession = nil
	q.Instance = install.Instance
	q.Action = model.PolicyFence
	q.OperationID = "abort-install"
	q.Payload = r.Receipt
	code, r, out = peerOwnerCall(t, f.b, q, identity.APIAction(q.Action))
	if code != 200 {
		t.Fatal(string(out))
	}
	q.Instance = f.a.f.cfg.InstanceID
	q.Action = model.PolicyRelease
	q.OperationID = "release-install"
	q.Payload = r.Receipt
	if code, _, out = peerOwnerCall(t, f.a, q, identity.APIAction(q.Action)); code != 200 {
		t.Fatal(string(out))
	}
	if code, _, _ = peerOwnerCall(t, f.b, install, identity.ActionPeerPolicyInstall); code == 200 {
		t.Fatal("late install passed a durable abort")
	}
	raw, proof, _ = mpcManifest(t, f, second, 1, policy.ManifestHash{})
	if code, _, out = installMPCPolicy(t, f, f.pair, second, 1, raw, proof, "second-install"); code != 200 {
		t.Fatal(string(out))
	}
}
