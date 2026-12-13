package canonicalcbor

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	p "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	"os"
	"testing"
)

func TestIndependentOwnerHPKEVector(t *testing.T) {
	var f struct {
		Body  string `json:"body_hex"`
		Hash  string `json:"hash_hex"`
		Nodes []struct {
			Role      core.NodeRole
			Seed      string `json:"recipient_seed"`
			Info      string
			Plaintext string
			Box       string `json:"sealed_input"`
		}
	}
	raw, e := os.ReadFile("../../../../protocol/testdata/owner-task-v1/hpke-vector.json")
	if e != nil || json.Unmarshal(raw, &f) != nil || len(f.Nodes) != 2 {
		t.Fatal("bad independent fixture", e)
	}
	c, _ := NewPairingCodec()
	body, _ := hex.DecodeString(f.Body)
	q, e := c.DecodeOwnerTask(body)
	if e != nil {
		t.Fatal(e)
	}
	hash, e := c.HashOwnerTask(q)
	if e != nil || hex.EncodeToString(hash[:]) != f.Hash {
		t.Fatal("grant digest")
	}
	draft := q
	draft.Deliveries = p.TaskDeliveries{}
	base, e := c.HashOwnerTask(draft)
	if e != nil {
		t.Fatal(e)
	}
	for _, node := range f.Nodes {
		box, e := base64.StdEncoding.DecodeString(node.Box)
		if e != nil {
			t.Fatal(e)
		}
		pin, e := p.SealedRecipient(box)
		dest := q.Deliveries.For(node.Role)
		if e != nil || dest.Recipient != pin || sha256.Sum256(box) != dest.CipherHash {
			t.Fatal("wrong recipient commitment")
		}
		info, e := p.InputInfo(q, node.Role, pin, p.SubmitInput, base)
		if e != nil || hex.EncodeToString(info) != node.Info {
			t.Fatal("wrong HPKE context")
		}
		seed, _ := hex.DecodeString(node.Seed)
		sk, e := hpke.DHKEM(ecdh.X25519()).NewPrivateKey(seed)
		if e != nil {
			t.Fatal(e)
		}
		opened, e := hpke.Open(sk, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), info, box[36:])
		want, _ := hex.DecodeString(node.Plaintext)
		if e != nil || !bytes.Equal(opened, want) {
			t.Fatal("independent HPKE interop", e)
		}
		clear(opened)
	}
}
