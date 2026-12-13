//go:build linux || darwin

package composition

import (
	"bytes"
	"encoding/json"
	api "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/api/local"
	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/management"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestManagementHTTPExportsOnlyToOwnerAndWritesSignedPolicy(t *testing.T) {
	f := newManagementFixture(t)
	active := f.active(t)
	pc, _ := canonical.NewPolicyManifestCodec()
	routes, e := api.NewManagementRoutes(f.n.management, f.c, f.id, pc)
	if e != nil {
		t.Fatal(e)
	}
	b := f.body(model.ExportMnemonic, "http-export", active.Wallet)
	b.InputID = "management-input-000000000000000011"
	q := f.request(t, b)
	body, _ := f.c.EncodeManagement(b)
	proof, _ := f.id.EncodeSignedOwnerCommand(q.Proof)
	var raw []byte
	e = f.password.Use(func(pwd []byte) error {
		var e error
		raw, e = json.Marshal(struct {
			Body     []byte `json:"body"`
			Proof    []byte `json:"proof"`
			Password []byte `json:"password"`
		}{body, proof, pwd})
		return e
	})
	if e != nil {
		t.Fatal(e)
	}
	defer clear(raw)

	call := func(h http.Handler, method, path string, raw []byte) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, bytes.NewReader(raw))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	path := "/v1/admin/wallets/" + string(active.Wallet.WalletID) + ":export-mnemonic"
	w := call(routes.Agent, "POST", path, raw)
	if w.Code != 404 || bytes.Contains(w.Body.Bytes(), []byte("abandon")) {
		t.Fatal("Agent export")
	}
	bad := append(append([]byte{}, raw[:len(raw)-1]...), []byte(`,"unexpected":true}`)...)
	w = call(routes.Admin, "POST", path, bad)
	if w.Code == 200 || bytes.Contains(w.Body.Bytes(), []byte("abandon")) {
		t.Fatal("malformed export")
	}
	w = call(routes.Admin, "POST", path, raw)
	if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("Owner export", w.Code)
	}
	var out struct {
		Mnemonic      string `json:"mnemonic"`
		HasPassphrase bool   `json:"has_passphrase"`
	}
	if e = json.Unmarshal(w.Body.Bytes(), &out); e != nil || out.Mnemonic != "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about" {
		t.Fatal("invalid controlled export")
	}
	w.Body.Reset()
	fields := f.nextPolicy(t, b.WalletRef())
	fields.Rules.TransactionCount++
	pq := f.policyRequest(t, fields, "http-policy-update", 0)
	manifest, _ := pc.EncodeSignedManifest(pq.Signed)
	proof, _ = f.id.EncodeSignedOwnerCommand(pq.Authorization)
	policyRaw, e := json.Marshal(struct {
		OperationID string `json:"operation_id"`
		Manifest    []byte `json:"manifest"`
		Proof       []byte `json:"proof"`
	}{string(pq.OperationID), manifest, proof})
	if e != nil {
		t.Fatal(e)
	}
	w = call(routes.Admin, "PUT", "/v1/admin/policies/"+string(b.Wallet), policyRaw)
	if w.Code != 200 {
		t.Fatal("policy PUT", w.Code, w.Body.String())
	}
	if got := f.nextPolicy(t, b.WalletRef()); got.PolicyVersion != 3 {
		t.Fatal("HTTP did not update policy")
	}
}
