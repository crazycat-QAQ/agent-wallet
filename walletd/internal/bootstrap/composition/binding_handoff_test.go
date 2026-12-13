//go:build linux || darwin

package composition

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/management"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"github.com/fxamacker/cbor/v2"
	"net/http"
	"testing"
	"time"
)

func TestAgentBindingHandoff(t *testing.T) {
	ctx := context.Background()
	f := newManagementFixture(t)
	ready, pkg := f.ready(t, f.stage(t, "create-handoff"))
	activation := f.activation(t, ready, pkg)
	pc, _ := canonicalcbor.NewPolicyManifestCodec()
	manifest := activation.Signed.Manifest
	raw, _ := pc.EncodeManifest(manifest)
	h, _ := pc.HashManifest(manifest)
	key := manifest.Fields().Agent.Key
	mode, _ := cbor.CanonicalEncOptions().EncMode()
	q := m.BindingApplication{Type: "agent.binding.draft.v1", Version: 1, Environment: f.cfg.cfg.Environment, Instance: f.cfg.cfg.InstanceID, Wallet: ready.Wallet.WalletID, Operation: "register-1", Application: "application-1", Manifest: raw, Hash: h[:], Public: key.PublicKey[:], Expires: time.Now().Add(10 * time.Minute).UnixMilli(), Recovery: &m.BindingRecovery{}}
	send := func(q m.BindingApplication, draft bool) m.HandoffView {
		t.Helper()
		body, e := mode.Marshal(q)
		if e != nil {
			t.Fatal(e)
		}
		hash := sha256.Sum256(append(append([]byte(q.Type), 0), body...))
		proof := f.proof(t, q.Operation, identity.MessageResource{Kind: identity.ResourceWallet, InstanceID: q.Instance, WalletID: q.Wallet}, q.Type, hash)
		out, e := f.n.management.OwnerHandoff(ctx, draft, body, proof)
		if e != nil {
			t.Fatal(e)
		}
		return out
	}
	draft := send(q, true)
	if draft.State != "DRAFT" || len(draft.Manifest) != 0 {
		t.Fatal("draft receipt")
	}
	pub, view, e := f.n.management.ClaimMaterial(ctx, q.Application)
	if e != nil || pub != key.PublicKey || !bytes.Equal(view.Manifest, raw) {
		t.Fatal("claim", e)
	}
	if wallet, e := f.n.management.Discover(ctx, key.PublicKey); e != nil || len(wallet) != 0 {
		t.Fatal("draft must not grant access", e, wallet)
	}
	proof, _ := f.id.EncodeSignedAgentRequest(activation.Possession)
	v, e := f.n.management.StorePossession(ctx, q.Application, view.Hash, proof)
	if e != nil || v.State != "PROVED" {
		t.Fatal("prove", e)
	}
	if again, e := f.n.management.StorePossession(ctx, q.Application, view.Hash, proof); e != nil || again.Issued != v.Issued {
		t.Fatal("duplicate", e)
	}
	read := m.BindingApplication{Type: "agent.binding.read.v1", Version: 1, Environment: q.Environment, Instance: q.Instance, Wallet: q.Wallet, Operation: "read-1", Application: q.Application}
	got := send(read, false)
	if !bytes.Equal(got.Proof, proof) || !bytes.Equal(got.Manifest, raw) {
		t.Fatal("owner read")
	}
	t.Run("remote read waits for a foreground transaction", func(t *testing.T) {
		h := &pairingHTTP{f: f.cfg, s: f.s, localNode: f.n}
		h.ownerClient, h.ownerURL = ownerHTTPSClient(t, h)
		read.Operation = "contended-read"
		body, err := mode.Marshal(read)
		if err != nil {
			t.Fatal(err)
		}
		hash := sha256.Sum256(append(append([]byte(read.Type), 0), body...))
		owner := f.proof(t, read.Operation, identity.MessageResource{Kind: identity.ResourceWallet, InstanceID: q.Instance, WalletID: q.Wallet}, read.Type, hash)
		sig, err := f.id.EncodeSignedOwnerCommand(owner)
		if err != nil {
			t.Fatal(err)
		}
		packet, err := json.Marshal(map[string][]byte{"body": body, "proof": sig})
		if err != nil {
			t.Fatal(err)
		}
		const path = "/v1/admin/agent-bindings:read"
		err = f.s.WithinTransaction(ctx, func(storage.TxPorts) error {
			short, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
			defer cancel()
			req, err := http.NewRequestWithContext(short, http.MethodPost, h.ownerURL+path, bytes.NewReader(packet))
			if err != nil {
				return err
			}
			req.Header.Set("Content-Type", "application/json")
			resp, err := h.ownerClient.Do(req)
			if resp != nil {
				resp.Body.Close()
				t.Errorf("Owner read returned HTTP %d while SQLite was occupied", resp.StatusCode)
			}
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("expected client deadline, got %v", err)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		code, result := h.send(t, h.ownerClient, http.MethodPost, path, packet, nil, nil)
		var recovered m.HandoffView
		if code != 200 || json.Unmarshal(result, &recovered) != nil || !bytes.Equal(recovered.Proof, proof) {
			t.Fatalf("original read after the writer released its transaction: HTTP %d", code)
		}
	})
}
