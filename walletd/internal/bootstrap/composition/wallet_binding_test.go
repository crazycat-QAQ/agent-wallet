//go:build linux || darwin

package composition

import (
	"context"
	"encoding/json"
	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	base "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	storemodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/storage"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"testing"
	"time"
)

func pairedPeerPair(t *testing.T) *peerPairFixture {
	t.Helper()
	f := readyPeerPair(t)
	q := model.Command{Action: model.PairConnect, Environment: f.a.f.cfg.Environment, Instance: f.a.f.cfg.InstanceID, PairingID: f.pair, OperationID: "pair-for-wallet", Profile: "policy"}
	code, _, out := peerOwnerCall(t, f.a, q, identity.ActionPeerConnect)
	if code != 200 {
		t.Fatal(code, string(out))
	}
	return f
}
func walletDeclaration(t *testing.T, f *peerPairFixture, id core.WalletID) base.WalletPeerBinding {
	t.Helper()
	var r model.SignedRecord
	e := f.a.s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
		var e error
		r, e = tx.Peering().Get(tx.Context(), f.a.f.cfg.InstanceID, model.InstanceBinding, f.pair)
		return e
	})
	if e != nil {
		t.Fatal(e)
	}
	var st struct{ Binding base.InstancePeerBinding }
	if json.Unmarshal(r.Body.Payload, &st) != nil {
		t.Fatal("bad instance binding")
	}
	c, _ := canonical.NewPairingCodec()
	hash, _ := c.HashInstanceBinding(st.Binding)
	now := time.Now()
	return base.WalletPeerBinding{Environment: f.a.f.cfg.Environment, WalletID: id, KeyRef: "key-" + string(id), InstanceBindingHash: hash, Devices: st.Binding.Devices, LocalPartyID: "party-a", PolicyPartyID: "party-b", ParticipantSet: [2]string{"party-a", "party-b"}, ProtocolID: base.ProtocolCMP, Threshold: 1, Version: 1, IssuedAt: identity.MessageTime(now.Add(-time.Second).UnixMilli()), ExpiresAt: identity.MessageTime(now.Add(time.Hour).UnixMilli())}
}
func proposeWallet(t *testing.T, h *pairingHTTP, pid string, b base.WalletPeerBinding, op string) (int, model.Result, []byte) {
	t.Helper()
	c, _ := canonical.NewPairingCodec()
	raw, e := c.EncodeWalletBinding(b)
	if e != nil {
		t.Fatal(e)
	}
	q := model.Command{Action: model.WalletPrepare, Environment: h.f.cfg.Environment, Instance: h.f.cfg.InstanceID, PairingID: pid, OperationID: core.OperationID(op), WalletID: b.WalletID, Version: b.Version, Payload: raw}
	return peerOwnerCall(t, h, q, identity.ActionPeerWalletPrepare)
}
func TestWalletOwnerProposalBindsExactParticipants(t *testing.T) {
	f := pairedPeerPair(t)
	b := walletDeclaration(t, f, "wallet-one")
	bad := b
	bad.InstanceBindingHash[0] ^= 1
	code, _, _ := proposeWallet(t, f.a, f.pair, bad, "wrong-instance-hash")
	if code == 200 {
		t.Fatal("wrong instance binding hash accepted")
	}
	code, ar, out := proposeWallet(t, f.a, f.pair, b, "wallet-propose-a")
	if code != 200 || ar.State != "WALLET_BINDING_PROPOSED" {
		t.Fatal(code, string(out))
	}
	code, br, out := proposeWallet(t, f.b, f.pair, b, "wallet-propose-b")
	if code != 200 || ar.Hash != br.Hash {
		t.Fatal("different wallet proposal", code, string(out))
	}
	for _, h := range []*pairingHTTP{f.a, f.b} {
		if e := h.s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
			rows, e := tx.Wallets().List(tx.Context(), storemodel.WalletQuery{InstanceID: h.f.cfg.InstanceID, Page: storemodel.PageRequest{Limit: 100}})
			if e != nil {
				return e
			}
			if len(rows) != 0 {
				t.Fatal("proposal created active wallet")
			}
			return nil
		}); e != nil {
			t.Fatal(e)
		}
	}
}

func applyWallet(t *testing.T, h *pairingHTTP, pid string, b base.WalletPeerBinding, op string) (int, model.Result, []byte) {
	t.Helper()
	c, _ := canonical.NewPairingCodec()
	raw, e := c.EncodeWalletBinding(b)
	if e != nil {
		t.Fatal(e)
	}
	return peerOwnerCall(t, h, model.Command{Action: model.WalletApply, Environment: h.f.cfg.Environment, Instance: h.f.cfg.InstanceID, PairingID: pid, OperationID: core.OperationID(op), WalletID: b.WalletID, Version: b.Version, Payload: raw}, identity.ActionPeerWalletApply)
}
func pendingWallet(t *testing.T, f *peerPairFixture, id core.WalletID) base.WalletPeerBinding {
	t.Helper()
	b := walletDeclaration(t, f, id)
	for _, h := range []*pairingHTTP{f.a, f.b} {
		if code, _, out := proposeWallet(t, h, f.pair, b, "prepare-"+string(id)); code != 200 {
			t.Fatal(code, string(out))
		}
		if code, _, out := applyWallet(t, h, f.pair, b, "apply-"+string(id)); code != 200 {
			t.Fatal(code, string(out))
		}
	}
	return b
}
func TestWalletApplyStagesOnlyBlockedMPCCandidates(t *testing.T) {
	f := pairedPeerPair(t)
	b := pendingWallet(t, f, "candidate-one")
	for _, h := range []*pairingHTTP{f.a, f.b} {
		e := h.s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
			ref := core.WalletRef{InstanceID: h.f.cfg.InstanceID, WalletID: b.WalletID}
			w, e := tx.Wallets().Get(tx.Context(), ref)
			if e != nil {
				return e
			}
			if w.Mode != core.WalletMPC2of2 || w.State != core.WalletRecoveryLocked {
				t.Fatal("candidate became usable", w.State)
			}
			_, _, e = tx.WalletKeys().Get(tx.Context(), ref)
			if e == nil {
				t.Fatal("binding faked wallet private material")
			}
			return nil
		})
		if e != nil {
			t.Fatal(e)
		}
	}
	other := walletDeclaration(t, f, "candidate-two")
	other.KeyRef = b.KeyRef
	code, _, out := proposeWallet(t, f.a, f.pair, other, "prepare-duplicate-key")
	if code != 200 {
		t.Fatal(code, string(out))
	}
	code, _, _ = applyWallet(t, f.a, f.pair, other, "apply-duplicate-key")
	if code == 200 {
		t.Fatal("same KeyRef acquired second ledger scope")
	}
}
func connectWallet(t *testing.T, h *pairingHTTP, pid string, b base.WalletPeerBinding, op string) (int, model.Result, []byte) {
	t.Helper()
	return peerOwnerCall(t, h, model.Command{Action: model.WalletConnect, Environment: h.f.cfg.Environment, Instance: h.f.cfg.InstanceID, PairingID: pid, OperationID: core.OperationID(op), WalletID: b.WalletID, Version: b.Version, Profile: "policy"}, identity.ActionPeerWalletConnect)
}
func TestWalletBindingTwoEndsMatchButWalletStaysBlocked(t *testing.T) {
	f := pairedPeerPair(t)
	b := pendingWallet(t, f, "bound-wallet")
	code, result, out := connectWallet(t, f.a, f.pair, b, "connect-wallet")
	if code != 200 || result.State != "WALLET_BOUND" {
		t.Fatal(code, string(out))
	}
	for _, h := range []*pairingHTTP{f.a, f.b} {
		e := h.s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
			r, e := tx.Peering().Get(tx.Context(), h.f.cfg.InstanceID, model.WalletBinding, string(b.WalletID))
			if e != nil {
				return e
			}
			if r.Body.State != "ACTIVE" {
				t.Fatal("wallet binding not active")
			}
			w, e := tx.Wallets().Get(tx.Context(), core.WalletRef{InstanceID: h.f.cfg.InstanceID, WalletID: b.WalletID})
			if e != nil {
				return e
			}
			if w.State != core.WalletRecoveryLocked {
				t.Fatal("binding silently activated MPC signing")
			}
			return nil
		})
		if e != nil {
			t.Fatal(e)
		}
	}
	q := model.Command{Action: model.WalletInspect, Environment: f.a.f.cfg.Environment, Instance: f.a.f.cfg.InstanceID, PairingID: f.pair, OperationID: "peer-wallet-state", WalletID: b.WalletID, Version: b.Version, Profile: "policy"}
	code, result, out = peerOwnerCall(t, f.a, q, identity.ActionPeerWalletRead)
	if code != 200 || result.State != "WALLET_BOUND" || len(result.Payload) == 0 {
		t.Fatal("peer scoped GET failed", code, string(out))
	}
	q.OperationID = "peer-unknown-wallet"
	q.WalletID = "unbound-wallet"
	code, _, _ = peerOwnerCall(t, f.a, q, identity.ActionPeerWalletRead)
	if code == 200 {
		t.Fatal("unbound wallet state leaked")
	}
}
func TestWalletBindingSameVersionConflictLocksBoth(t *testing.T) {
	f := pairedPeerPair(t)
	a := walletDeclaration(t, f, "conflict-wallet")
	b := a
	b.KeyRef = "different-key"
	for i, h := range []*pairingHTTP{f.a, f.b} {
		v := a
		if i == 1 {
			v = b
		}
		if code, _, out := proposeWallet(t, h, f.pair, v, "conflict-propose"); code != 200 {
			t.Fatal(code, string(out))
		}
		if code, _, out := applyWallet(t, h, f.pair, v, "conflict-apply"); code != 200 {
			t.Fatal(code, string(out))
		}
	}
	code, _, _ := connectWallet(t, f.a, f.pair, a, "conflict-connect")
	if code == 200 {
		t.Fatal("conflicting binding activated")
	}
	for _, h := range []*pairingHTTP{f.a, f.b} {
		if e := h.s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
			r, e := tx.Peering().Get(tx.Context(), h.f.cfg.InstanceID, model.WalletBinding, string(a.WalletID))
			if e != nil {
				return e
			}
			if r.Body.State != "CONFLICT" {
				t.Fatal("conflict not durably isolated", r.Body.State)
			}
			return nil
		}); e != nil {
			t.Fatal(e)
		}
	}
}
func TestWalletBindingCommitReplyLossRecoversSameHash(t *testing.T) {
	f := readyPeerPairWith(t, "wallet-drop")
	qpair := model.Command{Action: model.PairConnect, Environment: f.a.f.cfg.Environment, Instance: f.a.f.cfg.InstanceID, PairingID: f.pair, OperationID: "pair-before-wallet-drop", Profile: "policy"}
	if code, _, out := peerOwnerCall(t, f.a, qpair, identity.ActionPeerConnect); code != 200 {
		t.Fatal(code, string(out))
	}
	b := pendingWallet(t, f, "wallet-recovery")
	c, _ := canonical.NewPeeringCodec()
	q := model.Command{Action: model.WalletConnect, Environment: f.a.f.cfg.Environment, Instance: f.a.f.cfg.InstanceID, PairingID: f.pair, OperationID: "wallet-drop-connect", WalletID: b.WalletID, Version: b.Version, Profile: "policy"}
	raw, _ := c.EncodePeerCommand(q)
	hash, _ := c.HashPeerCommand(q)
	proof := pairingProof(t, f.a.s, f.a.f, identity.ActionPeerWalletConnect, string(q.OperationID), hash)
	if code, _ := f.a.call(t, f.a.client, "POST", "/v1/admin/peer-control", raw, proof, ""); code == 200 {
		t.Fatal("lost wallet commit advertised success")
	}
	getState := func(h *pairingHTTP) string {
		t.Helper()
		var r model.SignedRecord
		if e := h.s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
			var e error
			r, e = tx.Peering().Get(tx.Context(), h.f.cfg.InstanceID, model.WalletBinding, string(b.WalletID))
			return e
		}); e != nil {
			t.Fatal(e)
		}
		return r.Body.State
	}
	if getState(f.a) != "COMMITTING" || getState(f.b) != "ACTIVE" {
		t.Fatal("wallet unknown state discarded")
	}
	code, out := f.a.call(t, f.a.client, "POST", "/v1/admin/peer-control", raw, proof, "")
	if code != 200 {
		t.Fatal(code, string(out))
	}
	if getState(f.a) != "ACTIVE" || getState(f.b) != "ACTIVE" {
		t.Fatal("wallet did not converge")
	}
}
