//go:build linux || darwin

package composition

import (
	"bytes"
	"context"
	"encoding/json"
	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	base "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"testing"
)

func TestInstanceBindingCommitReplyLossRecoversSamePair(t *testing.T) {
	f := readyPeerPairWith(t, "commit-drop")
	c, _ := canonical.NewPeeringCodec()
	q := model.Command{Action: model.PairConnect, Environment: f.a.f.cfg.Environment, Instance: f.a.f.cfg.InstanceID, PairingID: f.pair, OperationID: "recover-pair", Profile: "policy"}
	raw, _ := c.EncodePeerCommand(q)
	hash, _ := c.HashPeerCommand(q)
	proof := pairingProof(t, f.a.s, f.a.f, identity.ActionPeerConnect, string(q.OperationID), hash)
	code, _ := f.a.call(t, f.a.client, "POST", "/v1/admin/peer-control", raw, proof, "")
	if code == 200 {
		t.Fatal("lost commit reply advertised complete")
	}
	get := func(h *pairingHTTP) model.SignedRecord {
		t.Helper()
		var r model.SignedRecord
		e := h.s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
			var e error
			r, e = tx.Peering().Get(tx.Context(), h.f.cfg.InstanceID, model.InstanceBinding, f.pair)
			return e
		})
		if e != nil {
			t.Fatal(e)
		}
		return r
	}
	a, b := get(f.a), get(f.b)
	if a.Body.State != "COMMITTING" || b.Body.State != "ACTIVE" {
		t.Fatal("unknown commit discarded", a.Body.State, b.Body.State)
	}
	code, out := f.a.call(t, f.a.client, "POST", "/v1/admin/peer-control", raw, proof, "")
	if code != 200 {
		t.Fatal("recovery failed", code, string(out))
	}
	var result model.Result
	if json.Unmarshal(out, &result) != nil || result.State != "PAIRED" {
		t.Fatal("not paired")
	}
	a, b = get(f.a), get(f.b)
	if a.Body.State != "ACTIVE" || b.Body.State != "ACTIVE" {
		t.Fatal("pair did not converge")
	}
	var aa, bb struct{ Binding base.InstancePeerBinding }
	if json.Unmarshal(a.Body.Payload, &aa) != nil || json.Unmarshal(b.Body.Payload, &bb) != nil || aa.Binding != bb.Binding || aa.Binding.PairingID != f.pair {
		t.Fatal("different persisted bindings")
	}
	beforeA, beforeB := append([]byte(nil), a.Body.Payload...), append([]byte(nil), b.Body.Payload...)
	code, out = f.a.call(t, f.a.client, "POST", "/v1/admin/peer-control", raw, proof, "")
	if code != 200 {
		t.Fatal(code, string(out))
	}
	a, b = get(f.a), get(f.b)
	if !bytes.Equal(a.Body.Payload, beforeA) || !bytes.Equal(b.Body.Payload, beforeB) {
		t.Fatal("retry rewrote committed pair")
	}
}
