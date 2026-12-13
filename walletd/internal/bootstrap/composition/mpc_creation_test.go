//go:build linux || darwin

package composition

import (
	"bytes"
	"context"
	"crypto/sha256"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/peertls"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/transport"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	p "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/mpc"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"testing"
	"time"
)

func protectedTask(t *testing.T) (*peerPairFixture, p.OwnerTask) {
	t.Helper()
	f, q := taskFixture(t)
	return f, deliverProtected(t, f, q)
}
func deliverProtected(t *testing.T, f *peerPairFixture, q p.OwnerTask) p.OwnerTask {
	t.Helper()
	q.Protection = p.TaskProtection{}
	q.Deliveries = p.TaskDeliveries{}
	hosts := []*pairingHTTP{f.a, f.b}
	boxes := make([][]byte, 2)
	for i, h := range hosts {
		pin := h.ensurePin(t)
		rk := testRecovery(h)
		rid, _ := p.RecoveryKeyID(rk)
		spec := p.NodeDelivery{Recipient: pin, Backup: p.RawBackupProtection(rid)}
		if i == 0 {
			q.Deliveries.Local = spec
		} else {
			q.Deliveries.Policy = spec
		}
	}
	for i, h := range hosts {
		boxes[i] = h.seal(t, q, p.SubmitInput, testWalletPassword(h), testRecovery(h))
		hash := sha256.Sum256(boxes[i])
		if i == 0 {
			q.Deliveries.Local.CipherHash = hash
		} else {
			q.Deliveries.Policy.CipherHash = hash
		}
	}
	raw, proof := signOwnerTask(t, q)
	for i, h := range hosts {
		if code, _ := h.call(t, h.client, "POST", "/v1/admin/tasks:submit", raw, proof, testWalletPassword(h), testRecovery(h)); code == 200 {
			t.Fatal("accepted plaintext")
		}
		if code, _ := h.taskPost(t, "submit", raw, proof, boxes[1-i], nil); code == 200 {
			t.Fatal("accepted wrong recipient")
		}
		damaged := bytes.Clone(boxes[i])
		damaged[len(damaged)-1] ^= 1
		if code, _ := h.taskPost(t, "submit", raw, proof, damaged, nil); code == 200 {
			t.Fatal("accepted changed ciphertext")
		}
		if code, out := h.taskPost(t, "submit", raw, proof, boxes[i], nil); code != 200 {
			t.Fatal(h.f.cfg.NodeRole, code, string(out))
		}
		h.boxes[q.ID] = boxes[i]
	}
	return q
}
func creationEndpoint(t *testing.T, f *peerPairFixture, a, b mpc.Protocol, fault func(*transport.TaskTransport) peertls.MPCHandler) *transport.TaskTransport {
	t.Helper()
	bh := f.b.provider.(taskHost)
	peer, e := newWalletTaskTransport(f.b.s, bh, f.b.f.cfg, b)
	if e != nil {
		t.Fatal(e)
	}
	id, _ := canonicalcbor.New()
	codec, _ := canonicalcbor.NewPeeringCodec()
	var handler peertls.MPCHandler = peer
	if fault != nil {
		handler = fault(peer)
	}
	server, e := peertls.StartWithMPC(context.Background(), "127.0.0.1:0", f.b.provider, codec, id, handler)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() {
		ctx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		server.Close(ctx)
	})
	cfg := f.a.f.cfg
	cfg.PeerEndpoints = map[string]string{"policy": "https://" + server.Address()}
	local, e := newWalletTaskTransport(f.a.s, f.a.provider.(taskHost), cfg, a)
	if e != nil {
		t.Fatal(e)
	}
	return local
}
func storedCandidate(t *testing.T, h *pairingHTTP, q p.OwnerTask) (out storage.ConfigCandidate, state core.WalletState, record m.Record) {
	t.Helper()
	e := h.s.WithinTransaction(storage.PeerAdmission(context.Background()), func(tx storage.TxPorts) error {
		c := tx.Context()
		r, e := tx.OwnerTasks().Get(c, h.f.cfg.InstanceID, q.ID)
		if e != nil {
			return e
		}
		old, e := tx.MPCSessions().Get(c, r.SessionID)
		if e != nil {
			return e
		}
		record = old.Record
		w, e := tx.Wallets().Get(c, core.WalletRef{InstanceID: h.f.cfg.InstanceID, WalletID: q.Wallet.WalletID})
		if e != nil {
			return e
		}
		state = w.State
		out, e = tx.MPCConfigs().Candidate(c, r.SessionID)
		return e
	})
	if e != nil {
		t.Fatal(e)
	}
	return
}
func TestProtectedCMPStoresIndependentCandidates(t *testing.T) {
	f, q := protectedTask(t)
	a := f.a.provider.(taskHost).TaskParticipant().Keygen()
	b := f.b.provider.(taskHost).TaskParticipant().Keygen()
	// Stop at the protocol result so candidate durability is tested independently of COMMIT.
	type onlyProtocol struct{ mpc.Protocol }
	client := creationEndpoint(t, f, onlyProtocol{a}, onlyProtocol{b}, nil)
	if e := client.Run(context.Background(), q.ID); e != nil {
		t.Fatal(e)
	}
	raw, proof := signOwnerTask(t, q)
	for _, n := range []struct {
		h   *pairingHTTP
		key byte
	}{{f.a, 18}, {f.b, 87}} {
		bad := n.h.seal(t, q, p.ExportInput, "", bytes.Repeat([]byte{99}, 32))
		auth := exportTestProof(t, n.h, q, bad)
		if code, _ := n.h.taskPost(t, "export-backup", raw, proof, bad, &auth); code == 200 {
			t.Fatal("foreign recovery key exported")
		}
		box := n.h.seal(t, q, p.ExportInput, "", bytes.Repeat([]byte{n.key}, 32))
		auth = exportTestProof(t, n.h, q, box)
		if code, _ := n.h.taskPost(t, "export-backup", raw, proof, n.h.boxes[q.ID], &auth); code == 200 {
			t.Fatal("submit receipt replayed for export")
		}
		if code, out := n.h.taskPost(t, "export-backup", raw, proof, box, &auth); code != 200 || len(out) < 1000 {
			t.Fatal("encrypted backup export", code, string(out))
		}

	}
	left, ls, l := storedCandidate(t, f.a, q)
	right, rs, r := storedCandidate(t, f.b, q)
	if ls != core.WalletBackupReady || rs != ls || l.State != m.Completed || r.State != m.Completed || l.Descriptor != r.Descriptor || left.ConfigID != right.ConfigID || left.EnvelopeHash == right.EnvelopeHash || left.RootPublic != right.RootPublic || left.ConfigID != l.OutcomeHash {
		t.Fatal("wrong staged material or lifecycle")
	}
}

func TestProtectedWalletWorkerCreatesFirstAdditionalAndKeygenOnly(t *testing.T) {
	a, af := namedNodeFixture(t, core.RoleLocal, "worker-real-a")
	b, bf := namedNodeFixture(t, core.RolePolicy, "worker-real-b")
	bf.cfg.PeerListenAddress = "127.0.0.1:0"
	bh := startPairingHTTP(t, b, bf)
	bh.unseal(t)
	server, e := NewPolicyPeerAPI(context.Background(), bh.policyNode, bf.cfg)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() {
		c, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		server.Close(c)
	})
	af.cfg.PeerEndpoints = map[string]string{"policy": "https://" + server.Address()}
	ah := startPairingHTTP(t, a, af)
	ah.unseal(t)
	f := &peerPairFixture{a: ah, b: bh}
	first := taskDeclaration(t, af, bf)
	wait := func(q p.OwnerTask, want core.WalletState) {
		t.Helper()
		ctx, cancel := context.WithTimeout(storage.PeerAdmission(context.Background()), 3*time.Minute)
		defer cancel()
		for ctx.Err() == nil {
			matches := 0
			for _, h := range []*pairingHTTP{f.a, f.b} {
				_ = h.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
					w, e := tx.Wallets().Get(tx.Context(), core.WalletRef{InstanceID: h.f.cfg.InstanceID, WalletID: q.Wallet.WalletID})
					if e == nil && w.State == want {
						matches++
					}
					return e
				})
			}
			if matches == 2 {
				return
			}
			time.Sleep(2 * time.Second)
		}
		for _, h := range []*pairingHTTP{f.a, f.b} {
			check := storage.PeerAdmission(context.Background())
			_ = h.s.WithinTransaction(check, func(tx storage.TxPorts) error {
				c := tx.Context()
				task, e := tx.OwnerTasks().Get(c, h.f.cfg.InstanceID, q.ID)
				if e != nil {
					t.Log(q.ID, e)
					return e
				}
				w, we := tx.Wallets().Get(c, core.WalletRef{InstanceID: h.f.cfg.InstanceID, WalletID: q.Wallet.WalletID})
				t.Log(h.f.cfg.NodeRole, q.ID, task.Phase, w.State, we)
				if task.SessionID != "" {
					s, e := tx.MPCSessions().Get(c, task.SessionID)
					t.Log("protocol", s.Record.State, s.Record.Failure, e)
					if e == nil {
						ev, e := tx.MPCSessions().LatestKeygen(c, storage.KeygenReportScope{WalletID: q.Wallet.WalletID, BindingHash: s.Record.Descriptor.Scope.WalletBindingHash}, string(q.ID))
						t.Log("task event", ev.Kind, e)
					}
				}
				return nil
			})
		}
		t.Fatal("worker", q.ID, "did not reach", want)
	}
	first = deliverProtected(t, f, first)
	wait(first, core.WalletActive)
	// Pair already exists. This task covers only the new wallet and its first Keygen.
	second := first
	second.ID = "CREATE2"
	second.EstablishPair = false
	second.Wallet.WalletID = "W2"
	second.Wallet.KeyRef = "K2"
	second = deliverProtected(t, f, second)
	wait(second, core.WalletActive)
	bind := second
	bind.Kind = p.WalletBind
	bind.Protection = p.TaskProtection{}
	bind.Deliveries = p.TaskDeliveries{}
	bind.RetryOpening = false
	bind.ID = "BIND3"
	bind.Wallet.WalletID = "W3"
	bind.Wallet.KeyRef = "K3"
	submitBoth(t, f, bind)
	wait(bind, core.WalletRecoveryLocked)
	third := bind
	third.Kind = p.KeygenOnly
	third.ID = "KEYGEN3"
	third.IssuedAt = identity.MessageTime(time.Now().Add(-time.Second).UnixMilli())
	third.ExpiresAt = third.IssuedAt + 300000
	third = deliverProtected(t, f, third)
	wait(third, core.WalletActive)
	for _, q := range []p.OwnerTask{first, second, third} {
		left, _, _ := storedCandidate(t, f.a, q)
		right, _, _ := storedCandidate(t, f.b, q)
		if left.ConfigID != right.ConfigID {
			t.Fatal(q.ID, "Config mismatch")
		}
	}
}
