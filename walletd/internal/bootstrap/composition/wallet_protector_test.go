//go:build darwin || linux

package composition

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/management"
)

func TestMPCWalletProtectorOnBothNodes(t *testing.T) {
	f, q := protectedTask(t)
	a, b := nodesFor(f)
	if e := creationEndpoint(t, f, a, b, nil).Run(context.Background(), q.ID); e != nil {
		t.Fatal(e)
	}
	cfg, _, _ := storedCandidate(t, f.a, q)
	codec, _ := canonical.NewManagementCodec()
	id, _ := canonical.New()
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{43}, 32))
	for _, h := range []*pairingHTTP{f.a, f.b} {
		t.Run(string(h.f.cfg.NodeRole), func(t *testing.T) {
			h.ownerClient, h.ownerURL = ownerHTTPSClient(t, h)
			ref := m.Body{Action: m.ChangeProtector, Environment: q.Pair.Environment, Instance: h.f.cfg.InstanceID, Wallet: q.Wallet.WalletID, Operation: "change", ExpectedVersion: 1}
			pin := h.ensurePin(t)
			info, e := codec.InputInfoForRole(ref, h.f.cfg.NodeRole, pin.Version, pin.KeyID)
			if e != nil {
				t.Fatal(e)
			}
			next := strings.Repeat("n", 1024)
			box := h.sealInput(t, pin, info, testWalletPassword(h), []byte(next))
			sum := sha256.Sum256(box)
			ref.InputID = hex.EncodeToString(sum[:])
			raw, _ := codec.EncodeManagement(ref)
			digest, _ := codec.HashManagement(ref)
			proof := pairingProofIssued(t, h.s, h.f, m.ChangeProtector, "change", digest, time.Now(), ref.Resource()).Message
			proof.MessageID = "change"
			proof.Expiry = proof.IssuedAt + 120000
			hash, e := id.HashOwnerCommand(proof)
			if e != nil {
				t.Fatal(e)
			}
			signed, e := id.EncodeSignedOwnerCommand(identity.SignedOwnerCommand{Message: proof, Signature: identity.MessageSignature(ed25519.Sign(key, hash[:]))})
			if e != nil {
				t.Fatal(e)
			}
			packet, _ := json.Marshal(map[string][]byte{"body": raw, "proof": signed, "sealed_input": box})
			path := "/v1/admin/wallets/" + string(ref.Wallet) + ":change-protector"
			for _, client := range []*http.Client{h.client, h.ownerClient} {
				code, data := h.send(t, client, "POST", path, packet, raw, signed)
				var receipt m.OperationReceipt
				if code != 200 || json.Unmarshal(data, &receipt) != nil || receipt.Phase != "COMPLETED" || receipt.Result["current_version"] != "2" {
					t.Fatalf("change %d %s", code, data)
				}
			}
			peer, _ := canonical.NewPeeringCodec()
			for i, pw := range []string{testWalletPassword(h), next} {
				cmd, p := makeUnlock(t, h, q, cfg.ConfigID, 30, "after-change", pw)
				body, _ := peer.EncodePeerCommand(cmd)
				code, data := h.call(t, h.ownerClient, "POST", "/v1/admin/peer-control", body, p, "")
				if (code == 200) != (i == 1) {
					t.Fatalf("unlock %d: %d %s", i, code, data)
				}
			}
		})
	}
}
