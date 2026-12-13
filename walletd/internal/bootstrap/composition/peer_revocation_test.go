//go:build linux || darwin

package composition

import (
	"bytes"
	"context"
	"encoding/json"
	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	base "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	policy "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/policy"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"net/http"
	"testing"
	"time"
)

func boundWallet(t *testing.T, f *peerPairFixture, id core.WalletID) base.WalletPeerBinding {
	t.Helper()
	b := pendingWallet(t, f, id)
	if code, _, out := connectWallet(t, f.a, f.pair, b, "connect-"+string(id)); code != 200 {
		t.Fatal(code, string(out))
	}
	return b
}
func TestPeerWalletRevocationAndVersionedRebind(t *testing.T) {
	f := pairedPeerPair(t)
	w1 := boundWallet(t, f, "revoked-one")
	w2 := boundWallet(t, f, "unrelated-two")
	policyRaw, policyProof, _ := mpcManifest(t, f, w1, 1, policy.ManifestHash{})
	if code, _, out := installMPCPolicy(t, f, f.pair, w1, 1, policyRaw, policyProof, "rebind-original-policy"); code != 200 {
		t.Fatal(code, string(out))
	}
	q := model.Command{Action: model.WalletRevoke, Environment: f.b.f.cfg.Environment, Instance: f.b.f.cfg.InstanceID, PairingID: f.pair, OperationID: "revoke-one", WalletID: w1.WalletID, Version: w1.Version}
	if code, _, out := peerOwnerCall(t, f.b, q, identity.ActionPeerWalletRevoke); code != 200 {
		t.Fatal(code, string(out))
	}
	inspect := model.Command{Action: model.WalletInspect, Environment: f.a.f.cfg.Environment, Instance: f.a.f.cfg.InstanceID, PairingID: f.pair, OperationID: "read-revoked", WalletID: w1.WalletID, Version: 1, Profile: "policy"}
	if code, _, _ := peerOwnerCall(t, f.a, inspect, identity.ActionPeerWalletRead); code == 200 {
		t.Fatal("revoked wallet accessible")
	}
	inspect.OperationID = "read-unrelated"
	inspect.WalletID = w2.WalletID
	if code, _, out := peerOwnerCall(t, f.a, inspect, identity.ActionPeerWalletRead); code != 200 {
		t.Fatal("unrelated wallet revoked", code, string(out))
	}
	q.Instance = f.a.f.cfg.InstanceID
	q.OperationID = "revoke-one-at-a"
	if code, _, out := peerOwnerCall(t, f.a, q, identity.ActionPeerWalletRevoke); code != 200 {
		t.Fatal(code, string(out))
	}
	c, _ := canonical.NewPairingCodec()
	oldHash, _ := c.HashWalletBinding(w1)
	next := w1
	next.Version = 2
	next.PreviousHash = oldHash
	next.IssuedAt = identity.MessageTime(time.Now().Add(-time.Second).UnixMilli())
	next.ExpiresAt = identity.MessageTime(time.Now().Add(time.Hour).UnixMilli())
	for _, h := range []*pairingHTTP{f.a, f.b} {
		if code, _, out := proposeWallet(t, h, f.pair, next, "rebind-propose"); code != 200 {
			t.Fatal(code, string(out))
		}
		if code, _, out := applyWallet(t, h, f.pair, next, "rebind-apply"); code != 200 {
			t.Fatal(code, string(out))
		}
	}
	if code, _, out := connectWallet(t, f.a, f.pair, next, "rebind-confirm"); code != 200 {
		t.Fatal(code, string(out))
	}
	sync := model.Command{Action: model.PolicySync, Environment: f.a.f.cfg.Environment, Instance: f.a.f.cfg.InstanceID, PairingID: f.pair, OperationID: "copy-policy-after-rebind", WalletID: w1.WalletID, Version: 1, Profile: "policy"}
	if code, result, out := peerOwnerCall(t, f.a, sync, identity.ActionPeerPolicySync); code != 200 || !bytes.Equal(result.Payload, policyRaw) {
		t.Fatal("original wallet policy history lost across rebind", code, string(out))
	}
	if code, _, _ := proposeWallet(t, f.a, f.pair, w1, "old-rebind"); code == 200 {
		t.Fatal("old binding revived")
	}
}
func TestPeerDeviceRevocationBlocksOldCertificateAndAllWallets(t *testing.T) {
	f := pairedPeerPair(t)
	w1 := boundWallet(t, f, "device-one")
	w2 := boundWallet(t, f, "device-two")
	q := model.Command{Action: model.DeviceRevoke, Environment: f.b.f.cfg.Environment, Instance: f.b.f.cfg.InstanceID, PairingID: f.pair, OperationID: "device-revoke", Version: 1}
	if code, _, out := peerOwnerCall(t, f.b, q, identity.ActionPeerDeviceRevoke); code != 200 {
		t.Fatal(code, string(out))
	}
	for _, id := range []core.WalletID{w1.WalletID, w2.WalletID} {
		if e := f.b.s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
			r, e := tx.Peering().Get(tx.Context(), f.b.f.cfg.InstanceID, model.WalletBinding, string(id))
			if e != nil {
				return e
			}
			if r.Body.State != "REVOKED" {
				t.Fatal("device wallet remained active")
			}
			return nil
		}); e != nil {
			t.Fatal(e)
		}
	}
	q = model.Command{Action: model.PairConnect, Environment: f.a.f.cfg.Environment, Instance: f.a.f.cfg.InstanceID, PairingID: f.pair, OperationID: "connect-revoked-device", Profile: "policy"}
	if code, _, _ := peerOwnerCall(t, f.a, q, identity.ActionPeerConnect); code == 200 {
		t.Fatal("old valid certificate bypassed device revoke")
	}
}
func TestPeerOwnDeviceRotationInvalidatesOldTLSMaterial(t *testing.T) {
	f := pairedPeerPair(t)
	oldWallet := boundWallet(t, f, "rotating-wallet")
	tlsIdentity, e := f.a.provider.PeerTLSIdentity(context.Background(), f.pair)
	if e != nil {
		t.Fatal(e)
	}
	oldDER := tlsIdentity.DER()
	tlsIdentity.Destroy()
	before, e := f.a.f.keys.InspectIdentity(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	var device identity.DeviceCredential
	if e = f.a.s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
		var e error
		device, e = tx.Identity().GetActiveDevice(tx.Context(), identity.DeviceSubjectRef{InstanceID: f.a.f.cfg.InstanceID, DeviceID: before.Device.DeviceID()})
		return e
	}); e != nil {
		t.Fatal(e)
	}
	c, _ := canonical.New()
	body := identity.DeviceRotationBody{InstanceID: f.a.f.cfg.InstanceID, OperationID: "own-device-rotate", DeviceID: device.Ref.DeviceID, ExpectedCredentialVersion: device.Ref.CredentialVersion, ExpectedRecordVersion: device.Version}
	hash, e := c.HashDeviceRotationBody(body)
	if e != nil {
		t.Fatal(e)
	}
	proof := pairingProof(t, f.a.s, f.a.f, identity.ActionDeviceRotate, string(body.OperationID), hash)
	id, _ := canonical.New()
	proofRaw, _ := id.EncodeSignedOwnerCommand(proof)
	request, _ := json.Marshal(struct {
		Body     identity.DeviceRotationBody `json:"body"`
		Proof    []byte                      `json:"proof"`
		Password []byte                      `json:"password"`
	}{body, proofRaw, []byte("CANARY-local-node-password")})
	r, err := http.NewRequest("POST", "http://unix/v1/admin/instance:rotate-device", bytes.NewReader(request))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Content-Type", "application/json")
	res, err := f.a.client.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var out json.RawMessage
	if json.NewDecoder(res.Body).Decode(&out) != nil || res.StatusCode != 200 {
		t.Fatal("rotate device", res.StatusCode, string(out))
	}
	clear(request)
	f.a.unsealOperation(t, "unseal-after-device-rotate")
	after, e := f.a.f.keys.InspectIdentity(context.Background())
	if e != nil || after.Device.KeyID == before.Device.KeyID || after.Device.DeviceID() != before.Device.DeviceID() {
		t.Fatal("device key not rotated", e)
	}
	q := model.Command{Action: model.PairConnect, Environment: f.a.f.cfg.Environment, Instance: f.a.f.cfg.InstanceID, PairingID: f.pair, OperationID: "connect-old-after-rotate", Profile: "policy"}
	if code, _, _ := peerOwnerCall(t, f.a, q, identity.ActionPeerConnect); code == 200 {
		t.Fatal("old device binding survived rotation")
	}
	// A fresh Owner-authorized pairing uses the same stable DeviceID and the
	// actual newly generated Device credential. Nothing copies the old pin.
	view := authorizePeerPair(t, f.a, f.b, "rotated")
	f.pair = view.PairingID
	q.PairingID = f.pair
	q.OperationID = "connect-new-device"
	if code, _, out := peerOwnerCall(t, f.a, q, identity.ActionPeerConnect); code != 200 {
		t.Fatal("new device could not pair", code, string(out))
	}
	if _, e = f.b.provider.VerifyPeerTLS(context.Background(), oldDER); e == nil {
		t.Fatal("superseded remote generation still trusted")
	}
	next := walletDeclaration(t, f, oldWallet.WalletID)
	next.Version = 2
	pairCodec, _ := canonical.NewPairingCodec()
	next.PreviousHash, _ = pairCodec.HashWalletBinding(oldWallet)
	for _, h := range []*pairingHTTP{f.a, f.b} {
		if code, _, out := proposeWallet(t, h, f.pair, next, "rotated-wallet-propose"); code != 200 {
			t.Fatal(code, string(out))
		}
		if code, _, out := applyWallet(t, h, f.pair, next, "rotated-wallet-apply"); code != 200 {
			t.Fatal(code, string(out))
		}
	}
	if code, _, out := connectWallet(t, f.a, f.pair, next, "rotated-wallet-confirm"); code != 200 {
		t.Fatal("wallet did not rebind to actual new device", code, string(out))
	}

}
