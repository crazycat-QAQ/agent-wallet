//go:build linux || darwin

package composition

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	cc "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/chain/evm"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/localhd"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/mpc/tauruscmp"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/localfs"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/sqlite"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/transport"
	wa "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/wallet"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	p "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	peer "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/signing"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/mpc"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/workers"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func approveRefresh(t *testing.T, f *peerPairFixture, q p.OwnerTask, current, source [32]byte, label string) string {
	t.Helper()
	id, _ := approveRefreshGrant(t, f, q, current, source, label)
	return id
}

func approveRefreshGrant(t *testing.T, f *peerPairFixture, q p.OwnerTask, current, source [32]byte, label string) (string, time.Time) {
	t.Helper()
	base, _ := cc.NewPairingCodec()
	binding, e := base.HashWalletBinding(q.Wallet)
	if e != nil {
		t.Fatal(e)
	}
	sid := sha256.Sum256([]byte(label))
	id := hex.EncodeToString(sid[:])
	b := peer.Command{Action: peer.RefreshWallet, Instance: f.a.f.cfg.InstanceID, Environment: q.Wallet.Environment, WalletID: q.Wallet.WalletID, PairingID: q.Pair.PairingID, Version: q.Wallet.Version, OperationID: core.OperationID(id), Payload: (m.RefreshIntent{Current: current, Source: source, Binding: binding, Destinations: q.Destinations}).Bytes()}
	pc, _ := cc.NewPeeringCodec()
	ic, _ := cc.New()
	draft, e := pc.HashPeerCommand(b)
	if e != nil {
		t.Fatal(e)
	}
	var boxes [2][]byte
	for i, h := range []*pairingHTTP{f.a, f.b} {
		pin := h.ensurePin(t)
		info, e := peer.RefreshInputInfo(draft, h.f.cfg.NodeRole, pin)
		if e != nil {
			t.Fatal(e)
		}
		boxes[i] = h.sealInput(t, pin, info, "", testRecovery(h))
		digest := sha256.Sum256(boxes[i])
		b.Possession = append(b.Possession, digest[:]...)
	}
	hash, e := pc.HashPeerCommand(b)
	if e != nil {
		t.Fatal(e)
	}
	k := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{43}, 32))
	now := time.Now()
	msg := identity.OwnerCommand{Header: identity.MessageHeader{Domain: identity.DomainOwnerCommand, APIVersion: 1, Environment: b.Environment, Resource: identity.MessageResource{Kind: identity.ResourceWallet, InstanceID: b.Instance, WalletID: b.WalletID}, Algorithm: identity.AlgorithmEd25519, KeyID: identity.IdentityKeyID(identity.IdentityPublicKey(k[32:])), CredentialVersion: 1, BodyType: "mpc.wallet.refresh.v1", BodyHash: hash}, MessageID: id, Request: identity.RequestBinding{RequestID: id, IdempotencyKey: id}, CommandSequence: 1, IssuedAt: identity.MessageTime(now.Add(-time.Second).UnixMilli()), Expiry: identity.MessageTime(now.Add(5 * time.Minute).UnixMilli())}
	d, e := ic.HashOwnerCommand(msg)
	if e != nil {
		t.Fatal(e)
	}
	proof := identity.SignedOwnerCommand{Message: msg, Signature: identity.MessageSignature(ed25519.Sign(k, d[:]))}
	cmd, _ := pc.EncodePeerCommand(b)
	sig, _ := ic.EncodeSignedOwnerCommand(proof)
	// A different envelope or wrong Owner signature must not allocate either slot.
	for _, fault := range []string{"other-recipient", "wrong-owner"} {
		box := boxes[0]
		signed := proof
		if fault == "other-recipient" {
			box = boxes[1]
		} else {
			signed.Signature[1] ^= 1
		}
		sp, _ := ic.EncodeSignedOwnerCommand(signed)
		raw, _ := json.Marshal(map[string][]byte{"body": cmd, "proof": sp, "sealed_input": box})
		code, _ := f.a.send(t, f.a.client, http.MethodPost, "/v1/admin/wallets/"+string(b.WalletID)+":refresh", raw, nil, nil)
		if code == 200 {
			t.Fatal("invalid refresh admitted", fault)
		}
	}
	for i, h := range []*pairingHTTP{f.b, f.a} {
		raw, _ := json.Marshal(map[string][]byte{"body": cmd, "proof": sig, "sealed_input": boxes[1-i]})
		code, out := h.send(t, h.client, http.MethodPost, "/v1/admin/wallets/"+string(b.WalletID)+":refresh", raw, nil, nil)
		if code != 200 {
			t.Fatalf("refresh grant %v %s", code, out)
		}
	}
	return id, time.UnixMilli(int64(msg.Expiry))
}

type lostRefreshReply struct {
	storage.UnitOfWork
	step atomic.Int32
}
type dropRefreshTx struct {
	storage.TxPorts
	drop *lostRefreshRepo
}

func (t dropRefreshTx) Refresh() storage.RefreshRepository { return t.drop }

type lostRefreshRepo struct {
	storage.RefreshRepository
	fault *lostRefreshReply
	hit   bool
}

func (r *lostRefreshRepo) Append(ctx context.Context, id string, st m.RefreshStatement) error {
	e := r.RefreshRepository.Append(ctx, id, st)
	if e == nil && r.fault.step.CompareAndSwap(int32(st.Step), 0) {
		r.hit = true
	}
	return e
}
func (f *lostRefreshReply) WithinTransaction(c context.Context, fn func(storage.TxPorts) error) error {
	var hit bool
	e := f.UnitOfWork.WithinTransaction(c, func(tx storage.TxPorts) error {
		r := &lostRefreshRepo{RefreshRepository: tx.Refresh(), fault: f}
		x := fn(dropRefreshTx{tx, r})
		hit = r.hit
		return x
	})
	if e == nil && hit {
		return core.ErrCommitUnknown
	}
	return e
}
func TestOwnerRefreshWorkflow(t *testing.T) {
	as, af := namedNodeFixture(t, core.RoleLocal, "refresh-a")
	bs, bf := namedNodeFixture(t, core.RolePolicy, "refresh-b")
	afault, bfault := &lostRefreshReply{UnitOfWork: as}, &lostRefreshReply{UnitOfWork: bs}
	f := &peerPairFixture{a: startPairingHTTP(t, afault, af), b: startPairingHTTP(t, bfault, bf)}
	f.a.unseal(t)
	f.b.unseal(t)
	q := deliverProtected(t, f, taskDeclaration(t, af, bf))
	f.pair = q.Pair.PairingID
	a, b := nodesFor(f)
	c := storage.PeerAdmission(context.Background())
	link := creationEndpoint(t, f, a, b, nil)
	if e := link.Run(c, q.ID); e != nil {
		t.Fatal(e)
	}
	old, _, _ := storedCandidate(t, f.a, q)
	unlock := func(id identity.MessageDigest, label string) {
		for _, h := range []*pairingHTTP{f.a, f.b} {
			unlockActiveTestWallet(t, h, q, id, label)
		}
	}
	active := func(h *pairingHTTP) identity.MessageDigest {
		var id identity.MessageDigest
		if e := h.s.WithinTransaction(c, func(tx storage.TxPorts) error {
			v, e := tx.MPCConfigs().Active(tx.Context(), core.WalletRef{InstanceID: h.f.cfg.InstanceID, WalletID: q.Wallet.WalletID})
			id = v.Config
			return e
		}); e != nil {
			t.Fatal(e)
		}
		return id
	}
	pub := func(h *pairingHTTP, id identity.MessageDigest) ([33]byte, error) {
		var pk [33]byte
		ref := core.WalletRef{InstanceID: h.f.cfg.InstanceID, WalletID: q.Wallet.WalletID}
		path, _ := wallet.ParseDerivationPath("m/0/7")
		prefix, _ := wallet.ParseDerivationPath("m/0")
		e := testConfigReader(h)(c, ref, id, func(c context.Context, scope mpc.ConfigScope, id identity.MessageDigest, raw secret.SecretBytes) error {
			var e error
			pk, e = tauruscmp.DerivePublic(c, scope, raw, id, prefix, path)
			return e
		})
		return pk, e
	}
	unlock(old.ConfigID, "unlock-c1")
	p1, e := pub(f.a, old.ConfigID)
	if e != nil {
		t.Fatal(e)
	}
	id := approveRefresh(t, f, q, old.ConfigID, old.ConfigID, "F1")
	afault.step.Store(m.RefreshCommit)
	bfault.step.Store(m.RefreshReceipt)
	if e = link.RunRefresh(c, id); e == nil || afault.step.Load() != 0 || active(f.a) != old.ConfigID || active(f.b) != old.ConfigID {
		t.Fatal("lost COMMIT", e)
	}
	if _, e = pub(f.a, old.ConfigID); e == nil {
		t.Fatal("ambiguous commit permitted ordinary derivation")
	}
	if e = link.RunRefresh(c, id); e == nil || bfault.step.Load() != 0 || active(f.a) != old.ConfigID || active(f.b) == old.ConfigID {
		t.Fatal("lost B receipt", e)
	}
	c2 := active(f.b)
	// Reopen both actual SQLite databases. No credential cache, worker,
	// key lease or original transport survives the lost policy receipt.
	restart := func(h *pairingHTTP, db *sqlite.Store) *pairingHTTP {
		if h.localNode != nil {
			h.localNode.Close()
		} else {
			h.policyNode.Close()
		}
		if e := h.f.keys.Close(c); e != nil {
			t.Fatal(e)
		}
		if e := db.Close(c); e != nil {
			t.Fatal(e)
		}
		next := *h.f
		fresh, e := sqlite.Open(c, sqlite.Options{Directory: localfs.Options{Path: next.cfg.DataDirectory, ExistingOnly: true, DevelopmentMode: true}})
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { fresh.Close(context.Background()) })
		next.keys, e = NewKeyRuntime(fresh, next.cfg.InstanceID, next.cfg)
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { next.keys.Close(context.Background()) })
		restarted := startPairingHTTP(t, fresh, &next)
		restarted.pin = h.pin // Owner keeps its verified public recipient configuration.
		restarted.unsealOperation(t, "reopen-F1")
		return restarted
	}
	f.a = restart(f.a, as)
	f.b = restart(f.b, bs)
	a, b = nodesFor(f)
	link = creationEndpoint(t, f, a, b, nil)
	registry, e := workers.Start(c, f.a.s, f.a.f.cfg.InstanceID, 1, workers.RefreshReceipts(f.a.provider.(taskHost).TaskParticipant(), link, f.a.s))
	if e != nil {
		t.Fatal(e)
	}
	defer registry.Close()
	deadline := time.Now().Add(25 * time.Second)
	for {
		op, e := f.a.provider.(taskHost).TaskParticipant().RefreshOperation(c, id)
		if e == nil && op.Statements[5].Step == m.RefreshDone {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("worker did not finish original F1", e)
		}
		time.Sleep(50 * time.Millisecond)
	}
	registry.Close()
	if active(f.a) != c2 {
		t.Fatal("inconsistent C2")
	}
	for _, h := range []*pairingHTTP{f.a, f.b} {
		pc, _ := cc.NewPeeringCodec()
		cmd := peer.Command{Action: peer.RefreshInspect, Environment: q.Pair.Environment, Instance: h.f.cfg.InstanceID, PairingID: f.pair, WalletID: q.Wallet.WalletID, Version: q.Wallet.Version, OperationID: "inspect-F1", Payload: []byte(id)}
		raw, e := pc.EncodePeerCommand(cmd)
		if e != nil {
			t.Fatal(e)
		}
		hash, _ := pc.HashPeerCommand(cmd)
		proof := pairingProofIssued(t, h.s, h.f, "mpc.refresh.inspect", "inspect-F1", hash, time.Now().Add(-time.Second), identity.MessageResource{Kind: identity.ResourceWallet, InstanceID: cmd.Instance, WalletID: cmd.WalletID})
		code, out := h.call(t, h.client, "POST", "/v1/admin/peer-control", raw, proof, "")
		var status peer.Result
		if code != 200 || json.Unmarshal(out, &status) != nil || status.State != "ACTIVE" {
			t.Fatal("inspect F1", code, string(out))
		}
	}
	unlock(c2, "unlock-c2")
	for _, h := range []*pairingHTTP{f.a, f.b} {
		p, e := pub(h, c2)
		if e != nil || p != p1 {
			t.Fatal("changed child", e)
		}
		if _, e = pub(h, old.ConfigID); e == nil {
			t.Fatal("historical ordinary derivation")
		}
	}
	// Lose both C2 online blobs and files. Also remove A1's online archive
	// to force the independent authenticated A1 file while B uses its B1 archive.
	for _, h := range []*pairingHTTP{f.a, f.b} {
		ref := core.WalletRef{InstanceID: h.f.cfg.InstanceID, WalletID: q.Wallet.WalletID}
		var file string
		if e := h.s.WithinTransaction(c, func(tx storage.TxPorts) error {
			r, v, e := tx.MPCConfigs().ActiveSource(tx.Context(), ref)
			if e != nil {
				return e
			}
			file = hex.EncodeToString(v.Backup[:])
			del := func(d m.Descriptor, id identity.MessageDigest) error {
				k := wa.MPCConfigAAD(d, h.f.cfg.NodeRole, id).Secret
				_, version, e := tx.Secrets().Get(tx.Context(), k)
				if e != nil {
					return e
				}
				return tx.Secrets().Delete(tx.Context(), k, version)
			}
			if e = del(r.Descriptor, c2); e != nil {
				return e
			}
			if h == f.a {
				oldRow, _, e := tx.Refresh().Archived(tx.Context(), ref, storage.ArchivedConfig{Config: old.ConfigID})
				if e != nil {
					return e
				}
				return del(oldRow.Descriptor, old.ConfigID)
			}
			return nil
		}); e != nil {
			t.Fatal(e)
		}
		if e = os.Remove(filepath.Join(h.f.cfg.DataDirectory+".recovery-packages", file)); e != nil {
			t.Fatal(e)
		}
	}
	hist := approveRefresh(t, f, q, c2, old.ConfigID, "historical-F2")
	if e = link.RunRefresh(c, hist); e != nil {
		t.Fatal("historical refresh", e)
	}
	c3 := active(f.a)
	if c3 == c2 || c3 == old.ConfigID || active(f.b) != c3 {
		t.Fatal("wrong new active")
	}
	unlock(c3, "unlock-c3")
	for _, h := range []*pairingHTTP{f.a, f.b} {
		p, e := pub(h, c3)
		if e != nil || p != p1 {
			t.Fatal("recovered child", e)
		}
		ref := core.WalletRef{InstanceID: h.f.cfg.InstanceID, WalletID: q.Wallet.WalletID}
		if e = h.s.WithinTransaction(c, func(tx storage.TxPorts) error {
			for _, id := range []identity.MessageDigest{old.ConfigID, c2} {
				_, v, e := tx.Refresh().Archived(tx.Context(), ref, storage.ArchivedConfig{Config: id})
				if e != nil {
					return e
				}
				if v.Config != id {
					return core.ErrScopeMismatch
				}
			}
			return nil
		}); e != nil {
			t.Fatal(e)
		}
	}
	signRecoveredGeneration(t, f, q, p1)
}

// The isolated post-recovery signature uses approved test parameters and the
// actual active Config reader, Taurus rounds, and paired mTLS transport.
func signRecoveredGeneration(t *testing.T, f *peerPairFixture, q p.OwnerTask, public [33]byte) {
	t.Helper()
	ctx := storage.PeerAdmission(context.Background())
	var source m.Record
	var mat wallet.CreationMaterial
	ref := core.WalletRef{InstanceID: f.a.f.cfg.InstanceID, WalletID: q.Wallet.WalletID}
	e := f.a.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		var e error
		source, mat, e = tx.MPCConfigs().ActiveSource(tx.Context(), ref)
		return e
	})
	if e != nil {
		t.Fatal(e)
	}
	prefix, _ := wallet.ParseDerivationPath("m/0")
	path, _ := wallet.ParseDerivationPath("m/0/7")
	plan := fixedProcessPlan(t, source.Descriptor, mat, path, public, 9)
	pc, _ := cc.NewEVMPlanCodec()
	ph, _ := pc.HashPlan(plan)
	digest, e := (evm.EIP1559UnsignedCodec{}).BuildSigningDigest(ctx, plan)
	if e != nil {
		t.Fatal(e)
	}
	value, _ := digest.Bytes32()
	op := m.OperationContext{Kind: m.Sign, RequestID: "C3-verify", ActiveConfigID: hex.EncodeToString(mat.Config[:]), PlanHash: [32]byte(ph), RequestProofHash: identity.MessageDigest{3}, AuthorizationReceiptHash: identity.MessageDigest{4}, AuthorizationKind: signing.AuthorizationAgent}
	d := newTestOperation(t, source.Descriptor, q.Wallet.ExpiresAt, op)
	auth := &testMPCOperation{approved: d}
	in := signing.ApprovedSigningInput{Root: wallet.RootKeyBinding{Ref: ref, KeyRef: q.Wallet.KeyRef}, BackendID: wallet.MPCBackendID, RequestID: op.RequestID, PlanHash: ph, SigningDigest: value, DerivationPath: path, ChainID: "1", AuthorizationKind: op.AuthorizationKind, RequestProofHash: op.RequestProofHash, AuthorizationReceiptHash: op.AuthorizationReceiptHash, ReservationID: "test-reservation", ActiveConfigID: op.ActiveConfigID}
	var algorithms [2]mpc.Protocol
	for i, h := range []*pairingHTTP{f.a, f.b} {
		if _, e = mpcGate(t, h, auth).Stage(ctx, f.pair, d, d.ExpiresAt); e != nil {
			t.Fatal(e)
		}
		algorithms[i], e = tauruscmp.NewDirectSign(h.f.cfg.NodeRole, testConfigReader(h), func(context.Context, m.Descriptor) (mpc.SignParameters, error) {
			return mpc.SignParameters{Input: in, Prefix: prefix, PublicKey: public, RootIdentityHash: mat.Public.RootIdentityHash()}, nil
		}, func(c context.Context, actual m.Descriptor, v signing.ApprovedSigningInput) (mpc.GateCommit, error) {
			return mpc.GateCommit{Input: v, SessionID: actual.Scope.SessionID, ExposureReceipt: identity.MessageDigest{1}, JournalHead: identity.MessageDigest{2}, Version: 1, CommittedAt: time.Now().UTC()}, nil
		}, func(c context.Context, _ m.Descriptor, r signing.SignatureResult) error {
			return (localhd.Secp256k1Signer{}).Verify(c, value, public, r.Signature)
		})
		if e != nil {
			t.Fatal(e)
		}
	}
	done := make(chan error, 1)
	server := serveMPC(t, f, mpcGate(t, f.b, auth), func(c context.Context, _ m.Record, conn *transport.Connection) {
		_, e := conn.Run(c, algorithms[1])
		done <- e
	})
	direct, e := transport.NewDirectWebSocketTransport(mpcGate(t, f.a, auth), refreshIsolatedSignPeer{f.a.provider}, map[string]string{"policy": "https://" + server.Address()}, f.pair, "policy")
	if e != nil {
		t.Fatal(e)
	}
	conn, e := direct.Open(ctx, d)
	if e != nil {
		t.Fatal(e)
	}
	defer conn.Close()
	if _, e = conn.Run(ctx, algorithms[0]); e != nil {
		t.Fatal(e)
	}
	if e = <-done; e != nil {
		t.Fatal(e)
	}
}

type refreshIsolatedSignPeer struct{ peering.Provider }

func (refreshIsolatedSignPeer) EnsureSigningPolicy(context.Context, string, core.WalletID, string) error {
	return nil
}
