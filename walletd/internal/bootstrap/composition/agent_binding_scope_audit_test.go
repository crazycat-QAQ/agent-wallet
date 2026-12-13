//go:build agentcli && (linux || darwin)

package composition

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"testing"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/sqlite"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/policy"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

// Check both authorities after competing Owner-approved grants.
func TestAgentBindingAuthorityInventory(t *testing.T) {
	f := pairedPeerPair(t)
	one, two := boundWallet(t, f, "W1"), boundWallet(t, f, "W2")
	c, _ := canonicalcbor.NewManagementCodec()
	id, _ := canonicalcbor.New()
	local := managementFixture{n: f.a.localNode, s: f.a.s.(*sqlite.Store), cfg: f.a.f, c: c, id: id,
		owner: ed25519.NewKeyFromSeed(bytes.Repeat([]byte{43}, 32)), password: managementTestSecret(t, "local-fixture-password"), recovery: managementTestSecret(t, "01234567890123456789012345678901")}
	defer clear(local.owner)
	ready, pkg := local.ready(t, local.stage(t, "scope-inventory"))
	localGrant := local.activation(t, ready, pkg)
	key := localGrant.Signed.Manifest.Fields().Agent.Key
	pc, _ := canonicalcbor.NewPolicyManifestCodec()
	type grant struct {
		wallet     pairing.WalletPeerBinding
		raw, proof []byte
	}
	pending := make([]grant, 0, 2)
	for _, w := range []pairing.WalletPeerBinding{one, two} {
		raw, proof, _ := mpcManifest(t, f, w, 1, policy.ManifestHash{})
		pending = append(pending, grant{w, raw, proof})
	}
	// The single Owner serializes A's command chain. Exercise the Local HD
	// winner first, then try the two independently authorized MPC proposals.
	if _, err := local.n.management.ActivateInitial(context.Background(), localGrant); err != nil {
		t.Fatal(err)
	}
	wallets, e := local.n.management.Discover(context.Background(), key.PublicKey)
	if e != nil || len(wallets) != 1 || wallets[0].ID != string(ready.Wallet.WalletID) {
		t.Fatal("discover Local HD", wallets, e)
	}
	for _, g := range pending {
		if code, _, _ := installMPCPolicy(t, f, f.pair, g.wallet, 1, g.raw, g.proof, "inventory-"+string(g.wallet.WalletID)); code == 200 {
			t.Fatal("duplicate MPC binding")
		}
	}
	err := f.a.s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
		actual, e := tx.Identity().GetActiveAgent(tx.Context(), localGrant.Signed.Manifest.Fields().Scope.Wallet)
		if e == nil && actual.Key != key {
			t.Fatal("unexpected Local HD credential")
		}
		return e
	})
	if err != nil {
		t.Fatal(err)
	}
	err = f.b.s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
		records, e := tx.Peering().List(tx.Context(), f.b.f.cfg.InstanceID, peering.PolicyRecord, "", 100)
		if e != nil {
			return e
		}
		count := 0
		for _, r := range records {
			var state struct{ Manifest []byte }
			if e = json.Unmarshal(r.Body.Payload, &state); e != nil {
				return e
			}
			m, e := pc.DecodeSignedManifest(state.Manifest)
			if e != nil {
				return e
			}
			if m.Manifest.Fields().Agent.Key == key && r.Body.State == "ACTIVE" {
				count++
				t.Logf("B policy head %s v%d", r.Body.ID, r.Body.Version)
			}
		}
		t.Logf("observed K1 ownership: A Local HD=1, B MPC=%d", count)
		if count != 0 {
			t.Fatal("duplicate MPC ownership")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
