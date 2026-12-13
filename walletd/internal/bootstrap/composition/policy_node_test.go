//go:build linux || darwin

package composition

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/management"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestPolicyNodeOwnerOnlyAPIAndRoleIsolation(t *testing.T) {
	ctx := context.Background()
	s, f := nodeFixture(t, core.RolePolicy)
	n, e := NewPolicyNode(ctx, s, f.keys, f.cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer n.Close()
	if ready, e := n.IdentityReady(ctx); e != nil || ready {
		t.Fatal("assembly unsealed keys", e)
	}
	if _, e := NewLocalNode(ctx, s, f.keys, f.cfg); e == nil {
		t.Fatal("policy installed local node")
	}
	bad := f.cfg
	bad.Environment = "other"
	if _, e := NewPolicyNode(ctx, s, f.keys, bad); e == nil {
		t.Fatal("wrong environment accepted")
	}
	root, e := os.MkdirTemp("/tmp", "aw-policy-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(root)
	root, e = filepath.EvalSymlinks(root)
	if e != nil {
		t.Fatal(e)
	}
	f.cfg.DevelopmentMode = true
	f.cfg.ListenAddress = filepath.Join(root, "run", "admin.sock")
	server, e := NewPolicyAPI(ctx, n, f.cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer server.Close(context.Background())
	tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", f.cfg.ListenAddress)
	}}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 10 * time.Second}
	call := func(method, path string, body []byte) (int, []byte) {
		t.Helper()
		r, e := http.NewRequest(method, "http://unix"+path, bytes.NewReader(body))
		if e != nil {
			t.Fatal(e)
		}
		r.Header.Set("Content-Type", "application/json")
		v, e := client.Do(r)
		if e != nil {
			t.Fatal(e)
		}
		defer v.Body.Close()
		var out json.RawMessage
		if e = json.NewDecoder(v.Body).Decode(&out); e != nil {
			t.Fatal(e)
		}
		if bytes.Contains(out, []byte("CANARY")) || bytes.Contains(out, []byte(`"Token"`)) {
			t.Fatal("secret leaked")
		}
		return v.StatusCode, out
	}
	check := func(state string) {
		t.Helper()
		code, raw := call("GET", "/v1/status", nil)
		var v map[string]any
		if json.Unmarshal(raw, &v) != nil || code != 200 || v["node_role"] != "policy" || v["state"] != state || len(v) != 5 {
			t.Fatal("wrong status", code, string(raw))
		}
		for _, path := range []string{"/v1/wallets", "/v1/capabilities", "/v1/transactions", "/v1/events", "/v1/admin/wallets", "/peer/v1/wallets/unknown/state", "/peer/v1/status"} {
			if code, _ := call("GET", path, nil); code != 404 {
				t.Fatal("unexpected GET route", path, code)
			}
		}
		for _, path := range []string{"/v1/transactions:prepare", "/v1/transactions/x:confirm", "/v1/wallets/x/addresses:derive", "/v1/admin/wallets:create", "/v1/admin/wallets:import", "/v1/admin/wallets/x:unlock", "/v1/admin/agents:enroll", "/peer/v1/pairing:claim", "/peer/v1/wallet-bindings:apply"} {
			if code, _ := call("POST", path, []byte(`{}`)); code != 404 {
				t.Fatal("unexpected POST route", path, code)
			}
		}
		entries, e := os.ReadDir(filepath.Dir(f.cfg.ListenAddress))
		if e != nil || len(entries) != 1 || entries[0].Name() != "admin.sock" {
			t.Fatal("Agent listener created", e)
		}
		for path, mode := range map[string]os.FileMode{filepath.Dir(f.cfg.ListenAddress): 0700, f.cfg.ListenAddress: 0600} {
			st, e := os.Stat(path)
			if e != nil || st.Mode().Perm() != mode {
				t.Fatal("unsafe policy socket permissions", e)
			}
		}
	}
	check("SEALED")
	mc, _ := canonical.NewManagementCodec()
	id, _ := canonical.New()
	b := model.Body{Action: identity.ActionInstanceUnseal, Environment: f.cfg.Environment, Instance: f.cfg.InstanceID, Operation: "policy-api-unseal", InputID: "policy-input-00000000000000000001", DurationSeconds: 60}
	bh, e := mc.HashManagement(b)
	if e != nil {
		t.Fatal(e)
	}
	owner := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{43}, 32))
	defer clear(owner)
	now := time.Now()
	var head identity.CommandChainHead
	if e := s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		var e error
		head, e = tx.Replay().GetOwnerHead(tx.Context(), f.cfg.InstanceID)
		return e
	}); e != nil {
		t.Fatal(e)
	}
	message := identity.OwnerCommand{Header: identity.MessageHeader{APIVersion: 1, Domain: identity.DomainOwnerCommand, Environment: b.Environment, Resource: b.Resource(), Algorithm: identity.AlgorithmEd25519, KeyID: identity.IdentityKeyID(identity.IdentityPublicKey(owner[32:])), CredentialVersion: 1, BodyType: "instance.unseal.v1", BodyHash: bh}, MessageID: "policy-unseal-proof", Request: identity.RequestBinding{RequestID: string(b.Operation), IdempotencyKey: "policy-unseal-idempotency"}, CommandSequence: 2, IssuedAt: identity.MessageTime(now.UnixMilli()), Expiry: identity.MessageTime(now.Add(5 * time.Minute).UnixMilli())}
	message.CommandSequence, message.PreviousCommandHash = head.Sequence+1, head.CommandHash
	h, e := id.HashOwnerCommand(message)
	if e != nil {
		t.Fatal(e)
	}
	proof := identity.SignedOwnerCommand{Message: message, Signature: identity.MessageSignature(ed25519.Sign(owner, h[:]))}
	body, _ := mc.EncodeManagement(b)
	wire := func(p identity.SignedOwnerCommand, pwd string) []byte {
		raw, e := id.EncodeSignedOwnerCommand(p)
		if e != nil {
			t.Fatal(e)
		}
		v, _ := json.Marshal(struct {
			Body     []byte `json:"body"`
			Proof    []byte `json:"proof"`
			Password []byte `json:"password"`
		}{body, raw, []byte(pwd)})
		return v
	}
	wrong := proof
	wrong.Signature[0] ^= 1
	if code, _ := call("POST", "/v1/admin/instance:unseal", wire(wrong, "CANARY-local-node-password")); code == 200 {
		t.Fatal("bad Owner accepted")
	}
	if code, _ := call("POST", "/v1/admin/instance:unseal", wire(proof, "wrong-password")); code == 200 {
		t.Fatal("bad password accepted")
	}
	check("SEALED")
	var first []byte
	for i := 0; i < 2; i++ {
		code, raw := call("POST", "/v1/admin/instance:unseal", wire(proof, "CANARY-local-node-password"))
		if code != 200 {
			t.Fatal("Owner unseal failed", code, string(raw))
		}
		if i == 0 {
			first = raw
		} else if !bytes.Equal(first, raw) {
			t.Fatal("unseal replay changed ACK")
		}
	}
	check("UNSEALED")
	if e = f.keys.InstanceLocker().Seal(ctx, f.cfg.InstanceID); e != nil {
		t.Fatal(e)
	}
	check("SEALED")
	n.Close()
	if _, e = n.IdentityReady(ctx); e == nil {
		t.Fatal("closed node used")
	}
	if _, e = json.Marshal(n); e == nil {
		t.Fatal("node serialized")
	}
	if _, e = f.keys.InstanceLocker().Status(ctx, f.cfg.InstanceID); e != nil {
		t.Fatal("borrowed runtime was closed")
	}
}
