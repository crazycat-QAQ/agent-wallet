//go:build linux || darwin

package composition

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/keyruntime"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	mgmt "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/management"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	peerport "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type pairingHTTP struct {
	stop          func()
	pin           *keyruntime.OwnerRecipientPin
	boxes         map[core.OperationID][]byte
	ownerClient   *http.Client
	ownerURL      string
	policyNode    *PolicyNode
	localNode     *LocalNode
	provider      peerport.Provider
	client, agent *http.Client
	s             storage.UnitOfWork
	f             *keyRuntimeFixtureConfig
}

func startPairingHTTP(t *testing.T, s storage.UnitOfWork, f *keyRuntimeFixtureConfig) *pairingHTTP {
	t.Helper()
	return startPairingHTTPWithClocks(t, s, f, time.Now, time.Now)
}

func startPairingHTTPWithClocks(t *testing.T, s storage.UnitOfWork, f *keyRuntimeFixtureConfig, admissionClock, pairingClock func() time.Time) *pairingHTTP {
	t.Helper()
	tempRoot := "/tmp"
	if os.Getenv("AW_CH9_CRASH_HELPER") == "1" {
		tempRoot = os.Getenv("AW_CH9_CRASH_ROOT")
	}
	root, e := os.MkdirTemp(tempRoot, "aw-pair-api-")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { os.RemoveAll(root) })
	root, e = filepath.EvalSymlinks(root)
	if e != nil {
		t.Fatal(e)
	}
	f.cfg.DevelopmentMode = true
	f.cfg.ListenAddress = filepath.Join(root, "run", "admin.sock")
	var stop func()
	var provider peerport.Provider
	var policyNode *PolicyNode
	var localNode *LocalNode
	if f.cfg.NodeRole == core.RolePolicy {
		n, e := newPolicyNode(context.Background(), context.Background(), s, f.keys, f.cfg, pairingClock)
		if e != nil {
			t.Fatal(e)
		}
		policyNode = n
		server, e := NewPolicyAPI(context.Background(), n, f.cfg)
		if e != nil {
			t.Fatal(e)
		}
		provider = n.management
		stop = func() { server.Close(context.Background()); n.Close() }
	} else {
		f.cfg.ListenAddress = filepath.Join(root, "run", "agent.sock")
		n, e := newLocalNode(context.Background(), context.Background(), s, f.keys, f.cfg, admissionClock, pairingClock)
		if e != nil {
			t.Fatal(e)
		}
		localNode = n
		server, e := NewLocalAPI(context.Background(), n, f.cfg)
		if e != nil {
			t.Fatal(e)
		}
		provider = n.management
		stop = func() { server.Close(context.Background()); n.Close() }
	}
	t.Cleanup(stop)
	client := func(path string) *http.Client {
		tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", path)
		}}
		t.Cleanup(tr.CloseIdleConnections)
		return &http.Client{Transport: tr, Timeout: 20 * time.Second}
	}
	out := &pairingHTTP{stop: stop, localNode: localNode, policyNode: policyNode, provider: provider, client: client(filepath.Join(root, "run", "admin.sock")), s: s, f: f}
	if f.cfg.NodeRole == core.RoleLocal {
		out.agent = client(f.cfg.ListenAddress)
	}
	return out
}

// Reconnect the same Agent test client to a replacement Local Unix socket.
// The Owner client and both servers retain their own operation deadlines.
func (h *pairingHTTP) reconnectAgent(previous *http.Client) {
	client := *previous
	client.Transport = h.agent.Transport
	h.agent = &client
}

func (h *pairingHTTP) call(t *testing.T, client *http.Client, method, path string, body []byte, proof identity.SignedOwnerCommand, password string, recovery ...[]byte) (int, []byte) {
	t.Helper()
	c, _ := canonical.New()
	p, e := c.EncodeSignedOwnerCommand(proof)
	if e != nil {
		t.Fatal(e)
	}
	var wire []byte
	if method != "GET" {
		var rk []byte
		if len(recovery) == 1 {
			rk = recovery[0]
		}
		wire, e = json.Marshal(struct {
			Body     []byte `json:"body"`
			Proof    []byte `json:"proof"`
			Password []byte `json:"password,omitempty"`
			Recovery []byte `json:"recovery_key,omitempty"`
		}{body, p, []byte(password), rk})
		if e != nil {
			t.Fatal(e)
		}
	}
	defer clear(wire)
	return h.send(t, client, method, path, wire, body, p)
}
func (h *pairingHTTP) managementClient() *http.Client {
	if h.ownerClient != nil {
		return h.ownerClient
	}
	return h.client
}

func (h *pairingHTTP) send(t *testing.T, client *http.Client, method, path string, wire, body, p []byte) (int, []byte) {
	t.Helper()
	base := "http://unix"
	if h.ownerClient != nil && client == h.ownerClient {
		base = h.ownerURL
	}
	r, e := http.NewRequest(method, base+path, bytes.NewReader(wire))
	if e != nil {
		t.Fatal(e)
	}
	r.Header.Set("Content-Type", "application/json")
	if method == "GET" {
		r.Header.Set("X-Wallet-Body", base64.StdEncoding.EncodeToString(body))
		r.Header.Set("X-Wallet-Proof", base64.StdEncoding.EncodeToString(p))
	}
	response, e := client.Do(r)
	if e != nil {
		t.Fatal(e)
	}
	defer response.Body.Close()
	var raw json.RawMessage
	if e = json.NewDecoder(response.Body).Decode(&raw); e != nil {
		t.Fatal(e)
	}
	for _, bad := range []string{"CANARY-", "WrappedIDK", "abandon abandon", `"Token"`, `"owner_proof"`, `"device_proof"`} {
		if bytes.Contains(raw, []byte(bad)) {
			t.Fatal("sensitive response")
		}
	}
	if response.Header.Get("Cache-Control") != "no-store" {
		t.Fatal("cacheable pairing response")
	}
	return response.StatusCode, raw
}
func (h *pairingHTTP) unseal(t *testing.T) { h.unsealOperation(t, "http-pair-unseal") }
func (h *pairingHTTP) unsealOperation(t *testing.T, op string) {
	t.Helper()
	c, _ := canonical.NewManagementCodec()
	b := mgmt.Body{Action: identity.ActionInstanceUnseal, Environment: h.f.cfg.Environment, Instance: h.f.cfg.InstanceID, Operation: core.OperationID(op), InputID: "http-pair-input-00000000000000001", DurationSeconds: 300}
	raw, e := c.EncodeManagement(b)
	if e != nil {
		t.Fatal(e)
	}
	hash, _ := c.HashManagement(b)
	code, out := h.call(t, h.client, "POST", "/v1/admin/instance:unseal", raw, pairingProof(t, h.s, h.f, b.Action, string(b.Operation), hash), "CANARY-local-node-password")
	if code != 200 {
		t.Fatal("unseal", code, string(out))
	}
}
func TestPairingHTTPBothAdminSurfacesAndNoPeerActivation(t *testing.T) {
	a, af := namedNodeFixture(t, core.RoleLocal, "http-local")
	b, bf := namedNodeFixture(t, core.RolePolicy, "http-policy")
	ah, bh := startPairingHTTP(t, a, af), startPairingHTTP(t, b, bf)
	c, _ := canonical.NewPairingCodec()
	draft := model.DraftBody{Environment: bf.cfg.Environment, Instance: bf.cfg.InstanceID, OperationID: "http-prepare-pair", Devices: model.Devices{Local: pairingDevice(t, af), Policy: pairingDevice(t, bf)}, LifetimeSeconds: 300}
	raw, _ := c.EncodePairingDraft(draft)
	hash, _ := c.HashPairingDraft(draft)
	before := pairingProof(t, b, bf, identity.ActionPairingDraft, string(draft.OperationID), hash)
	if code, out := bh.call(t, bh.client, "POST", "/v1/admin/pairings:prepare", raw, before, ""); code != 423 {
		t.Fatal("sealed pairing", code, string(out))
	}
	ah.unseal(t)
	bh.unseal(t)
	draftProof := pairingProof(t, b, bf, identity.ActionPairingDraft, string(draft.OperationID), hash)
	code, out := bh.call(t, bh.client, "POST", "/v1/admin/pairings:prepare", raw, draftProof, "")
	if code != 200 {
		t.Fatal("prepare", code, string(out))
	}
	var proposal model.View
	if e := json.Unmarshal(out, &proposal); e != nil || proposal.State != model.Created || proposal.OwnerAuthorized || proposal.PeerBound {
		t.Fatal("bad proposal", e)
	}
	grant, e := c.DecodePairingAuthorization(proposal.Authorization)
	if e != nil {
		t.Fatal(e)
	}
	wrong := grant
	wrong.Devices.Policy.DeviceID = "other-device"
	wrongRaw, _ := c.EncodePairingAuthorization(wrong)
	wrongHash, _ := c.HashPairingAuthorization(wrong)
	wrongProof := pairingProof(t, b, bf, identity.ActionPairingAuthorize, "http-mismatch", wrongHash)
	code, out = bh.call(t, bh.client, "POST", "/v1/admin/instances:pair", wrongRaw, wrongProof, "")
	if code != 409 {
		t.Fatal("mismatch status", code, string(out))
	}
	var rejected model.Outcome
	if e = json.Unmarshal(out, &rejected); e != nil || rejected.Rejection != model.AuthorizationMismatch || rejected.View.Attempts != 1 {
		t.Fatal("mismatch lost", e)
	}
	code, again := bh.call(t, bh.client, "POST", "/v1/admin/instances:pair", wrongRaw, wrongProof, "")
	if code != 409 || !bytes.Equal(out, again) {
		t.Fatal("HTTP failure repeated effect")
	}
	grantRaw, _ := c.EncodePairingAuthorization(grant)
	grantHash, _ := c.HashPairingAuthorization(grant)
	bp := pairingProof(t, b, bf, identity.ActionPairingAuthorize, "http-approve-b", grantHash)
	if code, _ := ah.call(t, ah.client, "POST", "/v1/admin/instances:pair", grantRaw, bp, ""); code != 401 {
		t.Fatal("foreign instance proof accepted", code)
	}
	if code, _ := ah.call(t, ah.agent, "POST", "/v1/admin/instances:pair", grantRaw, bp, ""); code != 404 {
		t.Fatal("Owner pairing on Agent socket", code)
	}
	code, out = bh.call(t, bh.client, "POST", "/v1/admin/instances:pair", grantRaw, bp, "")
	if code != 200 {
		t.Fatal("approve B", code, string(out))
	}
	var approvedB model.Outcome
	if e = json.Unmarshal(out, &approvedB); e != nil || !approvedB.View.OwnerAuthorized || approvedB.View.State != model.Authorized || approvedB.View.PeerBound {
		t.Fatal("bad B authorization", e)
	}
	ap := pairingProof(t, a, af, identity.ActionPairingAuthorize, "http-approve-a", grantHash)
	code, out = ah.call(t, ah.client, "POST", "/v1/admin/instances:pair", grantRaw, ap, "")
	if code != 200 {
		t.Fatal("approve A", code, string(out))
	}
	var approvedA model.Outcome
	if e = json.Unmarshal(out, &approvedA); e != nil || approvedA.View.AuthorizationHash != approvedB.View.AuthorizationHash || approvedA.View.PairingID != approvedB.View.PairingID || !approvedA.View.OwnerAuthorized || approvedA.View.PeerBound {
		t.Fatal("different A/B authorization", e)
	}
	read := model.ReadBody{Environment: bf.cfg.Environment, Instance: bf.cfg.InstanceID, PairingID: grant.PairingID, OperationID: "http-read-pair"}
	readRaw, _ := c.EncodePairingRead(read)
	rh, _ := c.HashPairingRead(read)
	rp := pairingProof(t, b, bf, identity.ActionPairingRead, string(read.OperationID), rh)
	code, out = bh.call(t, bh.client, "GET", "/v1/admin/pairings/"+grant.PairingID, readRaw, rp, "")
	if code != 200 {
		t.Fatal("read", code, string(out))
	}
	var view model.View
	if e = json.Unmarshal(out, &view); e != nil || view.Version != 3 || view.Attempts != 1 || !view.OwnerAuthorized || view.PeerBound {
		t.Fatal("wrong durable projection", e)
	}
	for _, h := range []*pairingHTTP{ah, bh} {
		if code, _ := h.call(t, h.client, "POST", "/peer/v1/pairing:claim", grantRaw, bp, ""); code != 404 {
			t.Fatal("Peer API prematurely opened", code)
		}
	}
}
