package tests

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"slices"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

func TestAgentChallengeWire(t *testing.T) {
	raw, err := os.ReadFile("../../protocol/testdata/agent-challenge-v1/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vs []struct {
		Domain, Purpose, Environment, Instance, Application, PublicKey, KeyID, Nonce, CBOR, SHA256, Signature string
		Issued, Expires                                                                                       uint64
	}
	if err = json.Unmarshal(raw, &vs); err != nil || len(vs) != 2 {
		t.Fatal("challenge vectors", err)
	}
	mode, err := cbor.CanonicalEncOptions().EncMode()
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range vs {
		t.Run(v.Purpose, func(t *testing.T) {
			hx := func(s string) []byte {
				b, e := hex.DecodeString(s)
				if e != nil {
					t.Fatal(e)
				}
				return b
			}
			domain := map[string]string{"binding.claim": "agent-wallet/agent-binding-claim/v1", "wallet.discovery": "agent-wallet/agent-discovery/v1"}[v.Purpose]
			if v.Domain != domain || domain == "" || (v.Application != "") != (v.Purpose == "binding.claim") {
				t.Fatal("wrong purpose")
			}
			validAt := func(now uint64) bool { return v.Issued <= now && now < v.Expires && v.Expires-v.Issued <= 60000 }
			if !validAt(v.Issued) || validAt(v.Expires) || validAt(v.Issued-1) {
				t.Fatal("challenge time window")
			}
			pub := hx(v.PublicKey)
			kid := sha256.Sum256(append([]byte("agent-wallet/ed25519-key-id/v1\x00"), pub...))
			m := map[int]any{1: v.Domain, 2: 1, 3: v.Purpose, 4: v.Environment, 5: v.Instance, 6: kid[:], 7: hx(v.Nonce), 8: v.Issued, 9: v.Expires}
			if v.Application != "" {
				m[10] = v.Application
			}
			check := func() ([]byte, [32]byte, bool) {
				b, e := mode.Marshal(m)
				if e != nil {
					t.Fatal(e)
				}
				h := sha256.Sum256(append([]byte(v.Domain), b...))
				return b, h, ed25519.Verify(pub, h[:], hx(v.Signature))
			}
			b, h, valid := check()
			if !valid || !bytes.Equal(kid[:], hx(v.KeyID)) || !bytes.Equal(b, hx(v.CBOR)) || !bytes.Equal(h[:], hx(v.SHA256)) {
				t.Fatal("wire mismatch")
			}
			for i, x := range map[int]any{1: "agent-wallet/agent-request/v1", 3: "agent.binding.v1", 4: "other", 5: "B", 6: make([]byte, 32), 7: make([]byte, 32), 9: v.Expires + 1} {
				old := m[i]
				m[i] = x
				_, _, ok := check()
				if ok {
					t.Fatalf("field %d not signed", i)
				}
				m[i] = old
			}
		})
	}
}

// Check the independent public JSON examples as the intended Go recipient would.
// A strict projection excludes internal WalletView fields even in nested records.
func TestAgentDiscoveryProjectionVectors(t *testing.T) {
	type unit struct {
		Decimals int
		Version  string
	}
	type asset struct {
		Contract string
		Unit     unit
	}
	type chain struct {
		Namespace string
		ChainID   string `json:"chain_id"`
		Profile   string `json:"profile_id"`
		Rules     int    `json:"rules_version"`
		Fee       string `json:"fee_contract"`
		Native    unit   `json:"native_unit"`
		Tokens    []asset
	}
	type wallet struct {
		WalletID   string `json:"wallet_id"`
		Mode       string
		Agent      string `json:"agent_id"`
		Credential string `json:"credential_version"`
		Binding    string `json:"binding_version"`
		Policy     string `json:"policy_version"`
		Actions    []string
		Chains     []chain
	}
	var samples []struct {
		Name     string
		Ok       bool
		Response json.RawMessage
	}
	readFixture := func(file string, target any) {
		t.Helper()
		raw, e := os.ReadFile("../../protocol/testdata/agent-challenge-v1/" + file)
		if e != nil {
			t.Fatal(e)
		}
		if e = json.Unmarshal(raw, target); e != nil {
			t.Fatal(e)
		}
	}
	readFixture("discovery.json", &samples)
	var challenges []struct {
		Purpose, Environment, Instance, KeyID, Nonce string
		Issued, Expires                              uint64
	}
	readFixture("vectors.json", &challenges)
	v := challenges[1]
	nonce, e := hex.DecodeString(v.Nonce)
	if e != nil || v.Purpose != "wallet.discovery" {
		t.Fatal("discovery challenge missing")
	}
	for _, s := range samples {
		var reply struct {
			Version     uint64
			Environment string
			Instance    string `json:"instance_id"`
			KeyID       string `json:"key_id"`
			Challenge   []byte
			Observed    uint64 `json:"observed_at"`
			Wallets     []wallet
		}
		reader := json.NewDecoder(bytes.NewReader(s.Response))
		reader.DisallowUnknownFields()
		ok := reader.Decode(&reply) == nil && reply.Version == 1 && reply.Environment == v.Environment && reply.Instance == v.Instance &&
			reply.KeyID == v.KeyID && bytes.Equal(reply.Challenge, nonce) && reply.Observed >= v.Issued && reply.Observed < v.Expires &&
			reply.Wallets != nil && len(reply.Wallets) <= 1
		if ok && len(reply.Wallets) == 1 {
			w := reply.Wallets[0]
			ok = w.WalletID == "W1" && w.Mode == "mpc_2of2" && w.Agent != "" && w.Credential == "1" && w.Binding == "1" &&
				w.Policy == "1" && slices.Contains(w.Actions, "wallet.read") && len(w.Chains) == 1 && w.Chains[0].ChainID == "8453"
		}
		if ok != s.Ok {
			t.Fatalf("projection %s: got %v", s.Name, ok)
		}
	}
}
