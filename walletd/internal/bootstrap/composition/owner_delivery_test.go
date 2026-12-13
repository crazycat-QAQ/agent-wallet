//go:build linux || darwin

package composition

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hpke"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	p "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"testing"
	"time"
)

func testRecovery(h *pairingHTTP) []byte {
	b := byte(18)
	if h.f.cfg.NodeRole == core.RolePolicy {
		b = 87
	}
	return bytes.Repeat([]byte{b}, 32)
}
func testWalletPassword(h *pairingHTTP) string {
	if h.f.cfg.NodeRole == core.RolePolicy {
		return "test wallet B"
	}
	return "test wallet A"
}
func (h *pairingHTTP) ensurePin(t *testing.T) p.RecipientRef {
	t.Helper()
	if h.pin == nil {
		c := context.Background()
		l, e := h.f.keys.InstanceLocker().Unseal(c, h.f.cfg.InstanceID, secret.UnlockRequest{Password: managementTestSecret(t, "CANARY-local-node-password"), Policy: secret.UnlockPolicy{Purposes: []secret.SecretPurpose{secret.PurposeInstanceAuthentication}}})
		if e != nil {
			t.Fatal(e)
		}
		v, e := h.f.keys.ProvisionOwnerRecipient(c, l, 1)
		if e != nil {
			t.Fatal(e)
		}
		h.pin = &v
		h.boxes = make(map[core.OperationID][]byte)
		h.unsealOperation(t, "after-owner-pin")
	}
	pub, e := base64.StdEncoding.DecodeString(h.pin.RecipientPublicKey)
	if e != nil {
		t.Fatal(e)
	}
	return p.RecipientRef{Version: h.pin.RecipientVersion, KeyID: p.OwnerRecipientID([32]byte(pub))}
}
func (h *pairingHTTP) seal(t *testing.T, q p.OwnerTask, purpose, password string, rk []byte) []byte {
	t.Helper()
	draft := q
	if purpose == p.SubmitInput && q.Sealed() {
		draft.Deliveries = p.TaskDeliveries{}
	}
	codec, _ := canonical.NewPairingCodec()
	hash, e := codec.HashOwnerTask(draft)
	if e != nil {
		t.Fatal(e)
	}
	pin := h.ensurePin(t)
	info, e := p.InputInfo(q, h.f.cfg.NodeRole, pin, purpose, hash)
	if e != nil {
		t.Fatal(e)
	}
	return h.sealInput(t, pin, info, password, rk)
}
func (h *pairingHTTP) sealInput(t *testing.T, pin p.RecipientRef, info []byte, password string, rk []byte) []byte {
	t.Helper()
	raw, _ := base64.StdEncoding.DecodeString(h.pin.RecipientPublicKey)
	pk, e := hpke.DHKEM(ecdh.X25519()).NewPublicKey(raw)
	if e != nil {
		t.Fatal(e)
	}
	plain := binary.BigEndian.AppendUint16(nil, uint16(len(password)))
	plain = append(plain, password...)
	plain = binary.BigEndian.AppendUint16(plain, uint16(len(rk)))
	plain = append(plain, rk...)
	defer clear(plain)
	ct, e := hpke.Seal(pk, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), info, plain)
	if e != nil {
		t.Fatal(e)
	}
	wire := binary.BigEndian.AppendUint32(nil, pin.Version)
	wire = append(wire, pin.KeyID[:]...)
	return append(wire, ct...)
}
func (h *pairingHTTP) taskPost(t *testing.T, action string, body []byte, proof identity.SignedOwnerCommand, box []byte, export *identity.SignedOwnerCommand) (int, []byte) {
	t.Helper()
	codec, _ := canonical.New()
	sig, e := codec.EncodeSignedOwnerCommand(proof)
	if e != nil {
		t.Fatal(e)
	}
	d := struct {
		Body   []byte `json:"body"`
		Proof  []byte `json:"proof"`
		Sealed []byte `json:"sealed_input,omitempty"`
		Export []byte `json:"export_proof,omitempty"`
	}{Body: body, Proof: sig, Sealed: box}
	if export != nil {
		d.Export, e = codec.EncodeSignedOwnerCommand(*export)
		if e != nil {
			t.Fatal(e)
		}
	}
	raw, e := json.Marshal(d)
	if e != nil {
		t.Fatal(e)
	}
	client := h.client
	if h.ownerClient != nil {
		client = h.ownerClient
	}
	return h.send(t, client, "POST", "/v1/admin/tasks:"+action, raw, nil, nil)
}
func exportTestProof(t *testing.T, h *pairingHTTP, q p.OwnerTask, box []byte) identity.SignedOwnerCommand {
	t.Helper()
	c, _ := canonical.NewPairingCodec()
	body, e := c.HashOwnerTask(q)
	if e != nil {
		t.Fatal(e)
	}
	_, grant := signOwnerTask(t, q)
	msg := grant.Message
	msg.Header.BodyHash = p.ExportHash(body, box)
	msg.Header.BodyType = p.ExportBodyType
	msg.Header.Resource = identity.MessageResource{Kind: identity.ResourceWallet, InstanceID: h.f.cfg.InstanceID, WalletID: q.Wallet.WalletID}
	msg.MessageID = "export-" + string(q.ID)
	msg.Request = identity.RequestBinding{RequestID: msg.MessageID, IdempotencyKey: msg.MessageID}
	msg.IssuedAt = identity.MessageTime(time.Now().Add(-time.Second).UnixMilli())
	msg.Expiry = msg.IssuedAt + 60000
	wire, _ := canonical.New()
	digest, e := wire.HashOwnerCommand(msg)
	if e != nil {
		t.Fatal(e)
	}
	sk := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{43}, 32))
	defer clear(sk)
	return identity.SignedOwnerCommand{Message: msg, Signature: identity.MessageSignature(ed25519.Sign(sk, digest[:]))}
}

func TestLegacyProtectedTaskUsesOriginalGrantAndSealedInputs(t *testing.T) {
	f, q := taskFixture(t)
	q.Protection.Local, _ = p.CommitProtection([]byte(testWalletPassword(f.a)), testRecovery(f.a))
	q.Protection.Policy, _ = p.CommitProtection([]byte(testWalletPassword(f.b)), testRecovery(f.b))
	body, proof := signOwnerTask(t, q)
	if code, _ := f.a.call(t, f.a.client, "POST", "/v1/admin/tasks:submit", body, proof, ""); code != 200 {
		t.Fatal("legacy A did not persist grant")
	}
	// A had the public grant before upgrading; B missed that delivery. The same
	// historical signature works at both hosts, with the original keyed commitment.
	f.b.ownerClient, f.b.ownerURL = ownerHTTPSClient(t, f.b)
	for _, h := range []*pairingHTTP{f.a, f.b} {
		wrong := h.seal(t, q, p.SubmitInput, "wrong", testRecovery(h))
		if code, _ := h.taskPost(t, "submit", body, proof, wrong, nil); code == 200 {
			t.Fatal("legacy password substitution")
		}
		box := h.seal(t, q, p.SubmitInput, testWalletPassword(h), testRecovery(h))
		if code, out := h.taskPost(t, "submit", body, proof, box, nil); code != 200 {
			t.Fatal("legacy delivery", code, string(out))
		}
	}
	a, b := nodesFor(f)
	if e := creationEndpoint(t, f, a, b, nil).Run(context.Background(), q.ID); e != nil {
		t.Fatal(e)
	}
	for _, h := range []*pairingHTTP{f.a, f.b} {
		_, state, _ := storedCandidate(t, h, q)
		if state != core.WalletActive {
			t.Fatal(state)
		}
		box := h.seal(t, q, p.ExportInput, "", testRecovery(h))
		auth := exportTestProof(t, h, q, box)
		if code, _ := h.taskPost(t, "export-backup", body, proof, box, &auth); code != 200 {
			t.Fatal("legacy grant export", code)
		}
	}
}

func TestUnavailableProtectionRejectsSignedTaskBeforeRegistration(t *testing.T) {
	f, q := taskFixture(t)
	for i, h := range []*pairingHTTP{f.a, f.b} {
		d := p.NodeDelivery{Recipient: p.RecipientRef{Version: 1, KeyID: identity.MessageDigest{byte(i + 1)}}, Backup: p.BackupProtection{Provider: "aws-kms", KeyRef: "arn:aws:kms:us-east-1:123456789012:key/11111111-2222-3333-4444-555555555555"}, CipherHash: identity.MessageDigest{byte(3 + i)}}
		if h == f.a {
			q.Deliveries.Local = d
		} else {
			d.Backup.KeyRef = "arn:aws:kms:us-east-1:123456789012:key/11111111-2222-3333-4444-666666666666"
			q.Deliveries.Policy = d
		}
	}
	raw, proof := signOwnerTask(t, q)
	for _, h := range []*pairingHTTP{f.a, f.b} {
		if code, _ := h.taskPost(t, "submit", raw, proof, nil, nil); code == 200 {
			t.Fatal("unavailable provider accepted")
		}
		e := h.s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
			_, e := tx.OwnerTasks().Get(tx.Context(), h.f.cfg.InstanceID, q.ID)
			return e
		})
		if !errors.Is(e, core.ErrNotFound) {
			t.Fatal("task mutated", e)
		}
	}
}
