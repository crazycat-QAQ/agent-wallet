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
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/peertls"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/sqlite"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/transport"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	p "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	peer "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	r "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/recovery"
	op "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/operations"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func freezeFixture(t *testing.T, f *peerPairFixture, q p.OwnerTask, newDevice p.Device) (r.Freeze, identity.SignedRecoveryCommand) {
	t.Helper()
	c := storage.PeerAdmission(context.Background())
	bc, _ := cc.NewPairingCodec()
	ic, _ := cc.New()
	bh, _ := bc.HashWalletBinding(q.Wallet)
	b := r.Freeze{Policy: f.b.f.cfg.InstanceID, Wallet: q.Wallet.WalletID, KeyRef: q.Wallet.KeyRef, Environment: q.Pair.Environment, ID: "W1-device-recovery", Pair: q.Pair.PairingID, Binding: bh, BindingVersion: q.Wallet.Version, NewLocal: newDevice}
	var head identity.CommandChainHead
	e := f.b.s.WithinTransaction(c, func(tx storage.TxPorts) error {
		v, e := tx.MPCConfigs().Active(tx.Context(), core.WalletRef{InstanceID: b.Policy, WalletID: b.Wallet})
		if e != nil {
			return e
		}
		b.Config = v.Config
		head, e = tx.Replay().GetOwnerHead(tx.Context(), b.Policy)
		return e
	})
	if e != nil {
		t.Fatal(e)
	}
	hash, e := ic.HashFreeze(b)
	if e != nil {
		t.Fatal(e)
	}
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{43}, 32))
	now := time.Now()
	msg := identity.RecoveryCommand{Header: identity.MessageHeader{APIVersion: 1, Domain: identity.DomainRecoveryCommand, Environment: b.Environment, Resource: identity.MessageResource{Kind: identity.ResourceWallet, InstanceID: b.Policy, WalletID: b.Wallet}, Algorithm: identity.AlgorithmEd25519, KeyID: identity.IdentityKeyID(identity.IdentityPublicKey(key[32:])), CredentialVersion: 1, BodyType: "recovery.start.v1", BodyHash: hash}, MessageID: string(b.ID), Request: identity.RequestBinding{RequestID: string(b.ID), IdempotencyKey: string(b.ID)}, CommandSequence: head.Sequence + 1, PreviousCommandHash: head.CommandHash, IssuedAt: identity.MessageTime(now.Add(-time.Second).UnixMilli()), Expiry: identity.MessageTime(now.Add(4 * time.Minute).UnixMilli())}
	d, e := ic.HashRecoveryCommand(msg)
	if e != nil {
		t.Fatal(e)
	}
	return b, identity.SignedRecoveryCommand{Message: msg, Signature: identity.MessageSignature(ed25519.Sign(key, d[:]))}
}
func postFreeze(t *testing.T, h *pairingHTTP, b r.Freeze, proof identity.SignedRecoveryCommand) (int, []byte) {
	ic, _ := cc.New()
	body, _ := ic.EncodeFreeze(b)
	sig, _ := ic.EncodeSignedRecoveryCommand(proof)
	raw, _ := json.Marshal(map[string][]byte{"body": body, "proof": sig})
	return h.send(t, h.managementClient(), "POST", "/v1/admin/recovery/local:start", raw, nil, nil)
}
func TestDirectOwnerFreeze(t *testing.T) {
	f, q := protectedTask(t)
	a, b := nodesFor(f)
	c := storage.PeerAdmission(context.Background())
	if e := creationEndpoint(t, f, a, b, nil).Run(c, q.ID); e != nil {
		t.Fatal(e)
	}
	_, fresh := namedNodeFixture(t, core.RoleLocal, "replacement")
	freeze, proof := freezeFixture(t, f, q, pairingDevice(t, fresh))
	f.b.ownerClient, f.b.ownerURL = ownerHTTPSClient(t, f.b)
	bad := proof
	bad.Signature[0] ^= 1
	if code, _ := postFreeze(t, f.b, freeze, bad); code == 200 {
		t.Fatal("bad signature")
	}
	for range 2 {
		code, out := postFreeze(t, f.b, freeze, proof)
		if code != 200 {
			t.Fatalf("freeze %d %s", code, out)
		}
	}
	if e := f.b.s.WithinTransaction(c, func(tx storage.TxPorts) error {
		ref := core.WalletRef{InstanceID: freeze.Policy, WalletID: freeze.Wallet}
		w, e := tx.Wallets().Get(tx.Context(), ref)
		if e != nil || w.State != core.WalletRecoveryLocked {
			return core.ErrInvalidTransition
		}
		v, e := tx.Peering().Get(tx.Context(), ref.InstanceID, peer.WalletBinding, string(ref.WalletID))
		if e != nil || v.Body.State != "REVOKED" {
			return core.ErrInvalidTransition
		}
		d, _, e := tx.MPCConfigs().ActiveSource(tx.Context(), ref)
		if e != nil {
			return e
		}
		if f.b.provider.(taskHost).CheckMPCBinding(tx.Context(), tx, freeze.Pair, d.Descriptor) == nil {
			return core.ErrStorageFailure
		}
		return nil
	}); e != nil {
		t.Fatal(e)
	}
}

func TestReplaceOfflineLocalWithFreshDatabase(t *testing.T) {
	old, q := protectedTask(t)
	a, b := nodesFor(old)
	if e := creationEndpoint(t, old, a, b, nil).Run(storage.PeerAdmission(context.Background()), q.ID); e != nil {
		t.Fatal(e)
	}
	replaceCreatedWallet(t, old, q, nil)
}
func TestRemoteBackupLostReceiptAndDiskLoss(t *testing.T) {
	runMPCSign(t, true, "remote-disk-loss")
}
func requireLostReceiptRecovery(t *testing.T, old *peerPairFixture, q p.OwnerTask, remote *remoteFixture, creation *transport.TaskTransport) {
	c := storage.PeerAdmission(context.Background())
	if e := creation.Run(c, q.ID); e == nil {
		t.Fatal("lost receipt allowed READY")
	}
	var first r.Receipt
	select {
	case first = <-remote.first:
	default:
		t.Fatal("no committed receipt to lose")
	}
	_, state, rec := storedCandidate(t, old.a, q)
	if state != core.WalletMaterialStaged || rec.Descriptor.Scope.SessionID != first.Object.Task {
		t.Fatal("lost task identity")
	}
	if e := creation.Run(c, q.ID); e != nil {
		t.Fatal("original CREATE1 retry", e)
	}
	meta := remote.manifest(t, old.a, q.Wallet.WalletID, first.Object.Package)
	if meta.Placement.Receipt != first {
		t.Fatal("retry changed stored receipt")
	}
}
func replaceCreatedWallet(t *testing.T, old *peerPairFixture, q p.OwnerTask, remote *remoteFixture, dropCheckpoint ...bool) (*peerPairFixture, r.Transfer) {
	c := storage.PeerAdmission(context.Background())
	ref := core.WalletRef{InstanceID: old.a.f.cfg.InstanceID, WalletID: q.Wallet.WalletID}
	var meta r.Metadata
	if e := old.a.s.WithinTransaction(c, func(tx storage.TxPorts) error {
		mat, e := tx.MPCConfigs().Active(tx.Context(), ref)
		if e != nil {
			return e
		}
		meta, e = tx.Recovery().Package(tx.Context(), ref, hex.EncodeToString(mat.Backup[:]))
		return e
	}); e != nil {
		t.Fatal(e)
	}
	var packet r.Envelope
	var e error
	var oldDevice identity.DeviceIdentity
	if remote == nil {
		packet, e = recoveryInventory(old.a.s, old.a.f.cfg).Files.Get(c, meta.ID)
		if e != nil {
			t.Fatal(e)
		}
	} else {
		meta = remote.manifest(t, old.a, q.Wallet.WalletID, meta.ID)
		v, e := old.a.f.keys.InspectIdentity(c)
		if e != nil {
			t.Fatal(e)
		}
		oldDevice = v.Device
	}
	db, af := namedNodeFixture(t, core.RoleLocal, "replacement-a")
	if remote != nil {
		af.cfg.BackupEndpoints = []r.Endpoint{remote.ep}
		remote.register(t, af, false)
	}
	af.cfg.EVMRPCProfiles = old.a.f.cfg.EVMRPCProfiles
	af.cfg.EVMPreparation = old.a.f.cfg.EVMPreparation
	var store storage.UnitOfWork = db
	if len(dropCheckpoint) > 0 && dropCheckpoint[0] {
		store = &dropLocalCheckpoint{UnitOfWork: db}
	}
	fresh := startPairingHTTP(t, store, af)
	fresh.reconnectAgent(old.a.agent)
	fresh.unseal(t)
	freeze, proof := freezeFixture(t, old, q, pairingDevice(t, af))
	old.a.localNode.Close()
	if e := old.a.f.keys.Close(c); e != nil {
		t.Fatal(e)
	}
	if remote != nil {
		if e = old.a.s.(*sqlite.Store).Close(c); e != nil {
			t.Fatal(e)
		}
		dir := old.a.f.cfg.DataDirectory
		if _, e = os.Stat(filepath.Join(dir+".recovery-packages", meta.ID)); e != nil {
			t.Fatal("A3 local backup missing before disk loss", e)
		}
		// Both paths belong exclusively to namedNodeFixture's t.TempDir().
		for _, p := range []string{dir, dir + ".recovery-packages"} {
			if e = os.RemoveAll(p); e != nil {
				t.Fatal(e)
			}
			if _, e = os.Stat(p); !os.IsNotExist(e) {
				t.Fatal("old A storage survived")
			}
		}
		remote.enroll(t, oldDevice, true)
		remote.registered.Store(true)
	}
	if code, out := postFreeze(t, old.b, freeze, proof); code != 200 {
		t.Fatal(code, string(out))
	}
	fresh.ownerClient, fresh.ownerURL = ownerHTTPSClient(t, fresh)
	old.b.ownerClient, old.b.ownerURL = ownerHTTPSClient(t, old.b)
	view := authorizePeerPair(t, fresh, old.b, "replace-pair")
	f := &peerPairFixture{a: fresh, b: old.b, pair: view.PairingID}
	pc, _ := cc.NewPeeringCodec()
	ic, _ := cc.New()
	localAlg, policyAlg := nodesFor(f)
	localTransport, e := newWalletTaskTransport(fresh.s, fresh.provider.(taskHost), fresh.f.cfg, localAlg)
	if e != nil {
		t.Fatal(e)
	}
	policyTransport, e := newWalletTaskTransport(f.b.s, f.b.provider.(taskHost), f.b.f.cfg, policyAlg)
	if e != nil {
		t.Fatal(e)
	}
	pa, e := newMPCSignProtocol(fresh.f.keys, fresh.provider.(taskHost).TaskParticipant(), core.RoleLocal)
	if e != nil {
		t.Fatal(e)
	}
	pb, e := newMPCSignProtocol(f.b.f.keys, f.b.provider.(taskHost).TaskParticipant(), core.RolePolicy)
	if e != nil {
		t.Fatal(e)
	}
	policyTransport.UseSignProtocol(pb)
	server, e := peertls.StartWithMPC(op.With(c, f.b.policyNode.limits), "127.0.0.1:0", f.b.provider, pc, ic, policyTransport)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { server.Close(c) })
	f.server = server
	client, e := transport.NewSigningClient(map[string]string{"policy": "https://" + server.Address()}, fresh.provider, pc, ic)
	if e != nil {
		t.Fatal(e)
	}
	if e = client.EnableSign(localTransport.Gate(), fresh.provider.(taskHost).TaskParticipant(), pa); e != nil {
		t.Fatal(e)
	}
	if e = fresh.localNode.management.InstallPeerCaller(client); e != nil {
		t.Fatal(e)
	}
	cmd := peer.Command{Action: peer.PairConnect, Environment: q.Pair.Environment, Instance: af.cfg.InstanceID, PairingID: f.pair, OperationID: "pair-for-recovery", Profile: "policy"}
	if code, _, out := peerOwnerCall(t, fresh, cmd, identity.ActionPeerConnect); code != 200 {
		t.Fatal(code, string(out))
	}
	binding := walletDeclaration(t, f, q.Wallet.WalletID)
	binding.KeyRef = q.Wallet.KeyRef
	binding.LocalPartyID = q.Wallet.LocalPartyID
	binding.PolicyPartyID = q.Wallet.PolicyPartyID
	binding.ParticipantSet = q.Wallet.ParticipantSet
	binding.Version = q.Wallet.Version + 1
	binding.PreviousHash = freeze.Binding
	binding.IssuedAt = identity.MessageTime(time.Now().Add(-2 * time.Second).UnixMilli())
	x := r.Transfer{Freeze: freeze, Binding: binding, Source: meta.Identity.MPC, Package: meta.ID, PolicyProtection: q.BackupFor(core.RolePolicy)}
	if remote != nil {
		x.Destinations = core.BackupDestinations{Local: remote.ep.ID(), Policy: remote.ep.ID()}
		x.SourceProfile = remote.ep.ID()
	}
	payload, e := ic.EncodeTransfer(x)
	if e != nil {
		t.Fatal(e)
	}
	sid := sha256.Sum256([]byte("replace-W1"))
	id := hex.EncodeToString(sid[:])
	cmd = peer.Command{Action: peer.ReplaceLocal, Environment: x.Freeze.Environment, Instance: af.cfg.InstanceID, PairingID: f.pair, WalletID: ref.WalletID, Version: binding.Version, OperationID: core.OperationID(id), Payload: payload}
	draft, e := pc.HashPeerCommand(cmd)
	if e != nil {
		t.Fatal(e)
	}
	var boxes [2][]byte
	for i, h := range []*pairingHTTP{fresh, f.b} {
		pin := h.ensurePin(t)
		info, e := peer.RefreshInputInfo(draft, h.f.cfg.NodeRole, pin)
		if e != nil {
			t.Fatal(e)
		}
		pwd := testWalletPassword(f.b)
		key := testRecovery(f.b)
		if i == 0 {
			pwd = "new-A-wallet-password"
			key = testRecovery(old.a)
		}
		boxes[i] = h.sealInput(t, pin, info, pwd, key)
		hash := sha256.Sum256(boxes[i])
		cmd.Possession = append(cmd.Possession, hash[:]...)
	}
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{43}, 32))
	hash, e := pc.HashPeerCommand(cmd)
	if e != nil {
		t.Fatal(e)
	}
	msg := identity.OwnerCommand{Header: identity.MessageHeader{APIVersion: 1, Domain: identity.DomainOwnerCommand, Environment: freeze.Environment, Resource: identity.MessageResource{Kind: identity.ResourceWallet, InstanceID: af.cfg.InstanceID, WalletID: freeze.Wallet}, Algorithm: identity.AlgorithmEd25519, KeyID: identity.IdentityKeyID(identity.IdentityPublicKey(key[32:])), CredentialVersion: 1, BodyType: "mpc.recovery.replace.v1", BodyHash: hash}, MessageID: id, Request: identity.RequestBinding{RequestID: id, IdempotencyKey: id}, CommandSequence: 1, IssuedAt: identity.MessageTime(time.Now().UnixMilli()), Expiry: identity.MessageTime(time.Now().Add(3 * time.Minute).UnixMilli())}
	digest, e := ic.HashOwnerCommand(msg)
	if e != nil {
		t.Fatal(e)
	}
	pr := identity.SignedOwnerCommand{Message: msg, Signature: identity.MessageSignature(ed25519.Sign(key, digest[:]))}
	body, e := pc.EncodePeerCommand(cmd)
	if e != nil {
		t.Fatal(e)
	}
	sig, _ := ic.EncodeSignedOwnerCommand(pr)
	for i, h := range []*pairingHTTP{fresh, f.b} {
		wire := map[string][]byte{"body": body, "proof": sig, "sealed_input": boxes[i]}
		if i == 0 && remote != nil {
			v, e := fresh.f.keys.InspectIdentity(c)
			if e != nil {
				t.Fatal(e)
			}
			ticket := r.Ticket{Object: meta.Placement.Receipt.Object, Recipient: v.Device, Recovery: freeze.ID}
			p := r.Permit{Ticket: ticket, Proof: backupOwnerProof(t, ticket.Namespace, "backup.fetch.v1", ticket.Digest())}
			if p.Ticket.Object.Generation != hex.EncodeToString(freeze.Config[:]) {
				t.Fatal("not A3")
			}
			for _, kind := range []string{"expired", "foreign-role", "wrong-device", "different-package"} {
				denied := p
				switch kind {
				case "expired":
					denied.Proof.Message.IssuedAt = identity.MessageTime(time.Now().Add(-4 * time.Minute).UnixMilli())
					denied.Proof.Message.Expiry = identity.MessageTime(time.Now().Add(-time.Minute).UnixMilli())
					digest, e := ic.HashOwnerCommand(denied.Proof.Message)
					if e != nil {
						t.Fatal(e)
					}
					denied.Proof.Signature = identity.MessageSignature(ed25519.Sign(key, digest[:]))
				case "foreign-role":
					denied.Ticket.Role = core.RolePolicy
				case "wrong-device":
					denied.Ticket.Recipient = oldDevice
				case "different-package":
					denied.Ticket.Package = hex.EncodeToString(make([]byte, 32))
				}
				if kind != "expired" {
					denied.Proof = backupOwnerProof(t, denied.Ticket.Namespace, "backup.fetch.v1", denied.Ticket.Digest())
				}
				bad, _ := json.Marshal(map[string]any{"body": body, "proof": sig, "sealed_input": boxes[i], "permit": denied})
				if code, _ := h.send(t, h.managementClient(), "POST", "/v1/admin/recovery/local:replace", bad, nil, nil); code == 200 {
					t.Fatal("invalid ticket accepted", kind)
				}
			}
			wire2 := map[string]any{"body": body, "proof": sig, "sealed_input": boxes[i], "permit": p}
			denied := p
			denied.Proof.Signature[0] ^= 1
			wire2["permit"] = denied
			bad, _ := json.Marshal(wire2)
			if code, _ := h.send(t, h.managementClient(), "POST", "/v1/admin/recovery/local:replace", bad, nil, nil); code == 200 {
				t.Fatal("unsigned fetch accepted")
			}
			wire2["permit"] = p
			raw, _ := json.Marshal(wire2)
			code, out := h.send(t, h.managementClient(), "POST", "/v1/admin/recovery/local:replace", raw, nil, nil)
			if code != 200 {
				t.Fatal("remote replacement", code, string(out))
			}
			continue
		}
		if i == 0 {
			altered := bytes.Clone(packet.Ciphertext)
			altered[len(altered)-1] ^= 1
			wire["package"] = altered
			bad, _ := json.Marshal(wire)
			if code, _ := h.send(t, h.managementClient(), "POST", "/v1/admin/recovery/local:replace", bad, nil, nil); code == 200 {
				t.Fatal("modified source package admitted")
			}
			wire["package"] = packet.Ciphertext
		}
		raw, _ := json.Marshal(wire)
		code, out := h.send(t, h.managementClient(), "POST", "/v1/admin/recovery/local:replace", raw, nil, nil)
		if code != 200 {
			t.Fatalf("replace %s: %d %s", h.f.cfg.NodeRole, code, out)
		}
	}
	newA, policy := nodesFor(f)
	link := creationEndpoint(t, f, newA, policy, nil)
	if e := link.RunRefresh(c, id); e != nil {
		t.Fatal("replace refresh", e)
	}
	if remote != nil && remote.fetch.Load() == 0 {
		t.Fatal("new A never downloaded A3")
	}
	var active [32]byte
	for i, h := range []*pairingHTTP{fresh, f.b} {
		ref := core.WalletRef{InstanceID: h.f.cfg.InstanceID, WalletID: freeze.Wallet}
		if e = h.s.WithinTransaction(c, func(tx storage.TxPorts) error {
			c := tx.Context()
			w, e := tx.Wallets().Get(c, ref)
			if e != nil || w.State != core.WalletRecoveryLocked {
				return core.ErrInvalidTransition
			}
			v, e := tx.DeviceRecovery().Replacement(c, ref)
			if e != nil || !v.Confirmed {
				return core.ErrInvalidTransition
			}
			d, mat, e := tx.MPCConfigs().ActiveSource(c, ref)
			if e != nil {
				return e
			}
			if d.Descriptor.Local.Device != freeze.NewLocal || mat.Config == freeze.Config || mat.Public.Root != meta.Identity.MPC.Root || mat.Public.Chain != meta.Identity.MPC.Chain || i == 1 && mat.Config != active {
				return core.ErrScopeMismatch
			}
			active = mat.Config
			if i == 1 {
				_, archived, x := tx.Refresh().Archived(c, ref, storage.ArchivedConfig{Config: freeze.Config})
				if x != nil || archived.Config != freeze.Config {
					return core.ErrScopeMismatch
				}
			}
			metadata, e := tx.Recovery().Package(c, ref, hex.EncodeToString(mat.Backup[:]))
			if remote != nil && metadata.Placement.Profile != remote.ep.ID() {
				return core.ErrScopeMismatch
			}
			return e
		}); e != nil {
			t.Fatal(e)
		}
	}
	return f, x
}
