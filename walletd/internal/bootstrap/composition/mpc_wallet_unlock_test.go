//go:build darwin || linux

package composition

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"testing"
	"time"

	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	mgmt "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/management"
	p "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

func makeUnlock(t *testing.T, h *pairingHTTP, task p.OwnerTask, config [32]byte, ttl uint32, op, password string) (peering.Command, identity.SignedOwnerCommand) {
	t.Helper()
	codec, _ := canonical.NewPeeringCodec()
	cmd := peering.Command{Action: peering.MPCWalletUnlock, Environment: task.Pair.Environment, Instance: h.f.cfg.InstanceID, PairingID: task.Pair.PairingID, WalletID: task.Wallet.WalletID, Version: task.Wallet.Version, OperationID: core.OperationID(op), Payload: binary.BigEndian.AppendUint32(append([]byte{}, config[:]...), ttl)}
	draft, err := codec.HashPeerCommand(cmd)
	if err != nil {
		t.Fatal(err)
	}
	pin := h.ensurePin(t)
	info, err := peering.MPCUnlockInputInfo(draft, h.f.cfg.NodeRole, pin)
	if err != nil {
		t.Fatal(err)
	}
	cmd.Possession = h.sealInput(t, pin, info, password, nil)
	return cmd, signUnlock(t, h, cmd)
}

func signUnlock(t *testing.T, h *pairingHTTP, cmd peering.Command) identity.SignedOwnerCommand {
	t.Helper()
	codec, _ := canonical.NewPeeringCodec()
	hash, err := codec.HashPeerCommand(cmd)
	if err != nil {
		t.Fatal(err)
	}
	resource := identity.MessageResource{Kind: identity.ResourceWallet, InstanceID: cmd.Instance, WalletID: cmd.WalletID}
	return pairingProofIssued(t, h.s, h.f, identity.ActionMPCWalletUnlock, string(cmd.OperationID), hash, time.Now().Add(-time.Second), resource)
}

func TestMPCWalletUnlockOnOwnerEndpoints(t *testing.T) {
	f, q := protectedTask(t)
	c := storage.PeerAdmission(context.Background())
	f.b.ownerClient, f.b.ownerURL = ownerHTTPSClient(t, f.b)
	codec, _ := canonical.NewPeeringCodec()
	post := func(h *pairingHTTP, client *http.Client, cmd peering.Command, proof identity.SignedOwnerCommand) (int, []byte) {
		t.Helper()
		body, err := codec.EncodePeerCommand(cmd)
		if err != nil {
			t.Fatal(err)
		}
		return h.call(t, client, "POST", "/v1/admin/peer-control", body, proof, "")
	}
	denied := func(h *pairingHTTP, client *http.Client, cmd peering.Command, proof identity.SignedOwnerCommand) {
		t.Helper()
		if code, _ := post(h, client, cmd, proof); code == 200 {
			t.Fatal("unexpected unlock", cmd.OperationID)
		}
	}
	success := func(h *pairingHTTP, client *http.Client, cmd peering.Command, proof identity.SignedOwnerCommand) int64 {
		t.Helper()
		code, raw := post(h, client, cmd, proof)
		var result peering.Result
		if code != 200 || json.Unmarshal(raw, &result) != nil || result.State != "WALLET_UNLOCKED" {
			t.Fatalf("unlock %s: %d %s", cmd.OperationID, code, raw)
		}
		var view struct {
			Instance core.InstanceID `json:"instance_id"`
			Wallet   core.WalletID   `json:"wallet_id"`
			Config   string          `json:"active_config_id"`
			Expires  int64           `json:"expires_at"`
		}
		if json.Unmarshal(result.Payload, &view) != nil || view.Instance != cmd.Instance || view.Wallet != cmd.WalletID || view.Config != hex.EncodeToString(cmd.Payload[:32]) || view.Expires <= time.Now().UnixMilli() {
			t.Fatal("incorrect public lease status")
		}
		if bytes.Contains(result.Payload, []byte("token")) || bytes.Contains(result.Payload, []byte(testWalletPassword(h))) {
			t.Fatal("secret in response")
		}
		return view.Expires
	}
	pre, proof := makeUnlock(t, f.a, q, [32]byte{1}, 30, "before-keygen", testWalletPassword(f.a))
	denied(f.a, f.a.client, pre, proof)
	a, b := nodesFor(f)
	if err := creationEndpoint(t, f, a, b, nil).Run(c, q.ID); err != nil {
		t.Fatal(err)
	}
	v, state, _ := storedCandidate(t, f.a, q)
	if state != core.WalletActive {
		t.Fatal(state)
	}
	config := v.ConfigID
	ref := func(h *pairingHTTP) core.WalletRef {
		return core.WalletRef{InstanceID: h.f.cfg.InstanceID, WalletID: q.Wallet.WalletID}
	}
	open := func(h *pairingHTTP) secret.WalletKeyHandle {
		t.Helper()
		handle, err := h.f.keys.OpenMPCConfigKey(c, ref(h), config)
		if err != nil {
			t.Fatal(err)
		}
		return handle
	}
	for _, h := range []*pairingHTTP{f.a, f.b} {
		if _, err := h.f.keys.OpenMPCConfigKey(c, ref(h), config); !errors.Is(err, core.ErrWalletLocked) {
			t.Fatal("creation granted operational access", err)
		}
	}
	wrong, pf := makeUnlock(t, f.a, q, config, 60, "wrong-password", "incorrect")
	denied(f.a, f.a.client, wrong, pf)
	wrong, pf = makeUnlock(t, f.a, q, [32]byte{9}, 60, "stale-config", testWalletPassword(f.a))
	denied(f.a, f.a.client, wrong, pf)

	bCmd, bProof := makeUnlock(t, f.b, q, config, 90, "unlock-b", testWalletPassword(f.b))
	corrupt := bCmd.Clone()
	corrupt.Possession[len(corrupt.Possession)-1] ^= 1
	denied(f.b, f.b.ownerClient, corrupt, bProof)
	// Even a properly signed command cannot open a damaged ciphertext or a
	// CREATE1 envelope, or substitute the other node's HPKE recipient.
	denied(f.b, f.b.ownerClient, corrupt, signUnlock(t, f.b, corrupt))
	for _, box := range [][]byte{f.b.boxes[q.ID], f.a.boxes[q.ID]} {
		other := bCmd.Clone()
		other.Possession = box
		denied(f.b, f.b.ownerClient, other, signUnlock(t, f.b, other))
	}
	extra := bCmd.Clone()
	extra.Possession = nil
	draft, err := codec.HashPeerCommand(extra)
	if err != nil {
		t.Fatal(err)
	}
	pin := f.b.ensurePin(t)
	info, err := peering.MPCUnlockInputInfo(draft, core.RolePolicy, pin)
	if err != nil {
		t.Fatal(err)
	}
	extra.Possession = f.b.sealInput(t, pin, info, testWalletPassword(f.b), testRecovery(f.b))
	denied(f.b, f.b.ownerClient, extra, signUnlock(t, f.b, extra))
	badSig := bProof
	badSig.Signature[0] ^= 1
	denied(f.b, f.b.ownerClient, bCmd, badSig)
	denied(f.a, f.a.client, bCmd, bProof)
	bExpiry := success(f.b, f.b.ownerClient, bCmd, bProof)
	aCmd, aProof := makeUnlock(t, f.a, q, config, 3, "unlock-a", testWalletPassword(f.a))
	denied(f.a, f.a.agent, aCmd, aProof)
	aExpiry := success(f.a, f.a.client, aCmd, aProof)
	if again := success(f.a, f.a.client, aCmd, aProof); again != aExpiry {
		t.Fatal("duplicate extended a lease")
	}
	for _, h := range []*pairingHTTP{f.a, f.b} {
		handle := open(h)
		inspectOpenedConfig(t, h, q, testWalletPassword(h), handle)
		deniedKey, err := handle.Derive(secret.PurposeSeed)
		deniedKey.Destroy()
		if err == nil {
			t.Fatal("MPC lease gave seed access")
		}
		handle.Destroy()
	}
	time.Sleep(time.Until(time.UnixMilli(aExpiry).Add(10 * time.Millisecond)))
	if _, err := f.a.f.keys.OpenMPCConfigKey(c, ref(f.a), config); !errors.Is(err, core.ErrWalletLocked) {
		t.Fatal("expired lease", err)
	}
	denied(f.a, f.a.client, aCmd, aProof)
	aNext, nextProof := makeUnlock(t, f.a, q, config, 60, "unlock-a-again", testWalletPassword(f.a))
	success(f.a, f.a.client, aNext, nextProof)
	denied(f.a, f.a.client, aCmd, aProof)
	if again := success(f.b, f.b.ownerClient, bCmd, bProof); again != bExpiry {
		t.Fatal("A renewal changed B")
	}
	h := open(f.a)
	h.Destroy()
	if err := f.a.f.keys.InstanceLocker().Seal(c, ref(f.a).InstanceID); err != nil {
		t.Fatal(err)
	}
	denied(f.a, f.a.client, aNext, nextProof)
	f.a.unsealOperation(t, "unseal-after-wallet-lease")
	denied(f.a, f.a.client, aNext, nextProof)
	if _, err := f.a.f.keys.OpenMPCConfigKey(c, ref(f.a), config); !errors.Is(err, core.ErrWalletLocked) {
		t.Fatal("restored lease after reseal", err)
	}
	// Reconstruct the node on its original SQLite. A spent proof can no
	// longer open the Config even after the new instance is unsealed.
	f.a.localNode.Close()
	if err := f.a.f.keys.Close(c); err != nil {
		t.Fatal(err)
	}
	next := *f.a.f
	next.keys, err = NewKeyRuntime(f.a.s, next.cfg.InstanceID, next.cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { next.keys.Close(context.Background()) })
	restarted := startPairingHTTP(t, f.a.s, &next)
	restarted.pin = f.a.pin
	restarted.unsealOperation(t, "unseal-after-restart")
	denied(restarted, restarted.client, aNext, nextProof)
	fresh, pf := makeUnlock(t, restarted, q, config, 60, "unlock-restarted-a", testWalletPassword(restarted))
	success(restarted, restarted.client, fresh, pf)
	h = open(restarted)
	inspectOpenedConfig(t, restarted, q, testWalletPassword(restarted), h)
	h.Destroy()

	// The legacy A-only LocalHD management path must reject an MPC wallet
	// before changing either its durable state or its in-memory grant.
	localLock := mgmt.Body{Action: identity.ActionWalletLock, Instance: ref(restarted).InstanceID, Environment: q.Pair.Environment, Wallet: q.Wallet.WalletID, Operation: "wrong-mode-lock", ExpectedVersion: 1}
	if err = restarted.s.WithinTransaction(c, func(tx storage.TxPorts) error {
		w, e := tx.Wallets().Get(tx.Context(), ref(restarted))
		localLock.ExpectedVersion = w.Version
		return e
	}); err != nil {
		t.Fatal(err)
	}
	control, _ := canonical.NewManagementCodec()
	wire, err := control.EncodeManagement(localLock)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := control.HashManagement(localLock)
	if err != nil {
		t.Fatal(err)
	}
	lockProof := pairingProofIssued(t, restarted.s, restarted.f, identity.ActionWalletLock, string(localLock.Operation), digest, time.Now().Add(-time.Second), localLock.Resource())
	if code, _ := restarted.call(t, restarted.client, "POST", "/v1/admin/wallets/"+string(q.Wallet.WalletID)+":lock", wire, lockProof, ""); code != 403 {
		t.Fatal("legacy lock", code)
	}
	h = open(restarted)
	h.Destroy()

	// B's expired lease independently denies access to its signing share.
	shortB, shortProof := makeUnlock(t, f.b, q, config, 1, "short-b", testWalletPassword(f.b))
	shortExpiry := success(f.b, f.b.ownerClient, shortB, shortProof)
	time.Sleep(time.Until(time.UnixMilli(shortExpiry).Add(10 * time.Millisecond)))
	if _, err := f.b.f.keys.OpenMPCConfigKey(c, ref(f.b), config); !errors.Is(err, core.ErrWalletLocked) {
		t.Fatal("B allowed signing key access after expiry", err)
	}
	denied(f.b, f.b.ownerClient, shortB, shortProof)
	open(restarted).Destroy()
	renewB, renewProof := makeUnlock(t, f.b, q, config, 60, "renew-expired-b", testWalletPassword(f.b))
	success(f.b, f.b.ownerClient, renewB, renewProof)
	h = open(f.b)
	defer h.Destroy()
	revoke := peering.Command{Action: peering.WalletRevoke, Environment: q.Pair.Environment, Instance: ref(f.b).InstanceID, PairingID: q.Pair.PairingID, WalletID: q.Wallet.WalletID, Version: q.Wallet.Version, OperationID: "revoke-unlocked-b"}
	if code, _, raw := peerOwnerCall(t, f.b, revoke, identity.ActionPeerWalletRevoke); code != 200 {
		t.Fatal(code, string(raw))
	}
	use, err := h.Derive(secret.PurposeMPCConfig)
	use.Destroy()
	if err == nil {
		t.Fatal("revocation allowed use of existing Config handle")
	}
	denied(f.b, f.b.ownerClient, bCmd, bProof)
}
