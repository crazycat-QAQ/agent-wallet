//go:build linux || darwin

package composition

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/peertls"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	base "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	peerport "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

type peerPairFixture struct {
	a, b   *pairingHTTP
	pair   string
	server *peertls.Server
}

func readyPeerPair(t *testing.T) *peerPairFixture { return readyPeerPairWith(t, "") }

type alteredPeerCaller struct {
	base     peerport.Caller
	mode     string
	injected *atomic.Bool
}

func (c alteredPeerCaller) Call(ctx context.Context, pid, profile string, q model.PeerRequest) (model.Result, error) {
	switch c.mode {
	case "signature":
		q.Proof.Signature[0] ^= 1
	case "body":
		q.Body.Version++
	case "target":
		q.Body.Instance = "other"
	}
	out, e := c.base.Call(ctx, pid, profile, q)
	if e == nil && c.mode == "commit-drop" && q.Body.Action == model.PairCommit && c.injected.CompareAndSwap(false, true) {
		return model.Result{}, core.ErrAuthenticationUnavailable
	}
	if e == nil && c.mode == "commit-kill" && q.Body.Action == model.PairCommit && c.injected.CompareAndSwap(false, true) {
		if os.Getenv("AW_CH9_CRASH_HELPER") != "1" {
			return model.Result{}, core.ErrInvalidArgument
		}
		if err := os.WriteFile(filepath.Join(os.Getenv("AW_CH9_CRASH_ROOT"), "ready"), []byte("committed"), 0600); err != nil {
			return model.Result{}, err
		}
		<-ctx.Done()
		return model.Result{}, ctx.Err()
	}
	if e == nil && c.mode == "wallet-drop" && q.Body.Action == model.WalletCommit && c.injected.CompareAndSwap(false, true) {
		return model.Result{}, core.ErrAuthenticationUnavailable
	}
	return out, e
}

// Put an independent foreground transaction in the slot at the first
// certificate lookup. The real provider must still validate its live keys.
type contendedPeerIdentity struct {
	peerport.Provider
	store storage.UnitOfWork
	used  atomic.Bool
}

func (p *contendedPeerIdentity) PeerTLSIdentity(ctx context.Context, pid string) (peerport.TLSIdentity, error) {
	if !p.used.CompareAndSwap(false, true) {
		return p.Provider.PeerTLSIdentity(ctx, pid)
	}
	entered, done := make(chan struct{}), make(chan error, 1)
	go func() {
		done <- p.store.WithinTransaction(storage.PeerAdmission(ctx), func(storage.TxPorts) error {
			close(entered)
			time.Sleep(100 * time.Millisecond)
			return nil
		})
	}()
	select {
	case <-entered:
	case err := <-done:
		return nil, err
	}
	id, err := p.Provider.PeerTLSIdentity(ctx, pid)
	if heldErr := <-done; heldErr != nil {
		if id != nil {
			id.Destroy()
		}
		return nil, heldErr
	}
	return id, err
}

func TestPeerControlTLSWithBusyStores(t *testing.T) {
	f := readyPeerPairWith(t, "tls-contention")
	q := model.Command{Action: model.PairConnect, Environment: f.a.f.cfg.Environment, Instance: f.a.f.cfg.InstanceID, PairingID: f.pair, OperationID: "busy-pair-connect", Profile: "policy"}
	code, r, raw := peerOwnerCall(t, f.a, q, identity.ActionPeerConnect)
	if code != 200 || r.State != "PAIRED" {
		t.Fatal("control-only mutual TLS during storage contention", code, string(raw))
	}
}

func readyPeerPairWith(t *testing.T, mode string) *peerPairFixture {
	t.Helper()
	a, af := namedNodeFixture(t, core.RoleLocal, "live-local")
	b, bf := namedNodeFixture(t, core.RolePolicy, "live-policy")
	ah, bh := startPairingHTTP(t, a, af), startPairingHTTP(t, b, bf)
	ah.unseal(t)
	bh.unseal(t)
	view := authorizePeerPair(t, ah, bh, "live")
	codec, _ := canonical.NewPeeringCodec()
	id, _ := canonical.New()
	clientProvider, serverProvider := ah.provider, bh.provider
	if mode == "tls-contention" {
		clientProvider = &contendedPeerIdentity{Provider: ah.provider, store: a}
		serverProvider = &contendedPeerIdentity{Provider: bh.provider, store: b}
	}
	server, e := peertls.Start(context.Background(), "127.0.0.1:0", serverProvider, codec, id)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		server.Close(ctx)
	})
	client, e := peertls.NewClient(map[string]string{"policy": "https://" + server.Address()}, clientProvider, codec, id)
	if e != nil {
		t.Fatal(e)
	}
	var caller peerport.Caller = client
	if mode != "" && mode != "tls-contention" {
		caller = alteredPeerCaller{client, mode, &atomic.Bool{}}
	}
	if e = ah.provider.(interface{ InstallPeerCaller(peerport.Caller) error }).InstallPeerCaller(caller); e != nil {
		t.Fatal(e)
	}
	return &peerPairFixture{ah, bh, view.PairingID, server}
}
func authorizePeerPair(t *testing.T, ah, bh *pairingHTTP, prefix string) base.View {
	t.Helper()
	af, bf, b := ah.f, bh.f, bh.s
	c, _ := canonical.NewPairingCodec()
	d := base.DraftBody{Environment: bf.cfg.Environment, Instance: bf.cfg.InstanceID, OperationID: core.OperationID(prefix + "-prepare"), Devices: base.Devices{Local: pairingDevice(t, af), Policy: pairingDevice(t, bf)}, LifetimeSeconds: 300}
	raw, _ := c.EncodePairingDraft(d)
	hash, _ := c.HashPairingDraft(d)
	code, out := bh.call(t, bh.managementClient(), "POST", "/v1/admin/pairings:prepare", raw, pairingProof(t, b, bf, identity.ActionPairingDraft, string(d.OperationID), hash), "")
	if code != 200 {
		t.Fatal(code, string(out))
	}
	var view base.View
	if e := json.Unmarshal(out, &view); e != nil {
		t.Fatal(e)
	}
	grant, e := c.DecodePairingAuthorization(view.Authorization)
	if e != nil {
		t.Fatal(e)
	}
	gh, _ := c.HashPairingAuthorization(grant)
	for _, h := range []*pairingHTTP{bh, ah} {
		code, out = h.call(t, h.managementClient(), "POST", "/v1/admin/instances:pair", view.Authorization, pairingProof(t, h.s, h.f, identity.ActionPairingAuthorize, prefix+"-approve", gh), "")
		if code != 200 {
			t.Fatal(code, string(out))
		}
		issuePeerCertificate(t, h, view.PairingID, prefix+"-cert")
	}
	return view
}
func issuePeerCertificate(t *testing.T, h *pairingHTTP, pair, op string) {
	t.Helper()
	c, _ := canonical.NewPeeringCodec()
	q := model.Command{Action: model.CertificateIssue, Environment: h.f.cfg.Environment, Instance: h.f.cfg.InstanceID, PairingID: pair, OperationID: core.OperationID(op), Version: 1}
	raw, _ := c.EncodePeerCommand(q)
	hash, _ := c.HashPeerCommand(q)
	code, out := h.call(t, h.managementClient(), "POST", "/v1/admin/peer-control", raw, pairingProof(t, h.s, h.f, identity.ActionPeerCertificate, op, hash), "")
	if code != 200 {
		t.Fatal("certificate", code, string(out))
	}
}
func peerOwnerCall(t *testing.T, h *pairingHTTP, q model.Command, action identity.APIAction) (int, model.Result, []byte) {
	t.Helper()
	c, _ := canonical.NewPeeringCodec()
	raw, e := c.EncodePeerCommand(q)
	if e != nil {
		t.Fatal(e)
	}
	hash, _ := c.HashPeerCommand(q)
	code, out := h.call(t, h.client, "POST", "/v1/admin/peer-control", raw, pairingProof(t, h.s, h.f, action, string(q.OperationID), hash), "")
	var result model.Result
	if code == 200 && json.Unmarshal(out, &result) != nil {
		t.Fatal("bad result")
	}
	return code, result, out
}
func TestPeerRealMutualTLSAndLiveRevocation(t *testing.T) {
	f := readyPeerPair(t)
	q := model.Command{Action: model.PairConnect, Environment: f.a.f.cfg.Environment, Instance: f.a.f.cfg.InstanceID, PairingID: f.pair, OperationID: "live-connect", Profile: "policy"}
	code, result, out := peerOwnerCall(t, f.a, q, identity.ActionPeerConnect)
	if code != 200 || result.State != "PAIRED" {
		t.Fatal("mTLS failed", code, string(out))
	}
	// A TLS client without a Device-attested client certificate is rejected.
	tr := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, InsecureSkipVerify: true, ServerName: f.pair + ".peer.agent-wallet"}}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 5 * time.Second}
	response, e := client.Post("https://"+f.server.Address()+"/peer/v1/pairing:claim", "application/json", nil)
	if e == nil {
		response.Body.Close()
		t.Fatal("client without certificate accepted")
	}
	if e = f.b.f.keys.InstanceLocker().Seal(context.Background(), f.b.f.cfg.InstanceID); e != nil {
		t.Fatal(e)
	}
	q.OperationID = "after-policy-seal"
	code, _, _ = peerOwnerCall(t, f.a, q, identity.ActionPeerConnect)
	if code == 200 {
		t.Fatal("sealed Policy continued Peer authentication")
	}
}

func TestPeerMutualTLSDoesNotReplaceMessageSignature(t *testing.T) {
	for _, mode := range []string{"signature", "body", "target"} {
		t.Run(mode, func(t *testing.T) {
			f := readyPeerPairWith(t, mode)
			q := model.Command{Action: model.PairConnect, Environment: f.a.f.cfg.Environment, Instance: f.a.f.cfg.InstanceID, PairingID: f.pair, OperationID: "bad-message", Profile: "policy"}
			code, _, _ := peerOwnerCall(t, f.a, q, identity.ActionPeerConnect)
			if code == 200 {
				t.Fatal("mTLS bypassed signed body binding")
			}
		})
	}
}

func TestVerifiedPeerReadsDetachHistoricalBytes(t *testing.T) {
	f := readyPeerPair(t)
	err := f.b.s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
		c, instance := tx.Context(), f.b.f.cfg.InstanceID
		record, err := tx.Peering().Get(c, instance, model.CertificateRecord, f.pair)
		if err != nil {
			return err
		}
		pair, err := tx.Pairings().Get(c, instance, f.pair)
		if err != nil {
			return err
		}
		payload := bytes.Clone(record.Body.Payload)
		request := bytes.Clone(pair.Event.RequestBody)
		for range 2 {
			clear(record.Body.Payload)
			clear(pair.Event.RequestBody)
			record, err = tx.Peering().Get(c, instance, model.CertificateRecord, f.pair)
			if err != nil {
				return err
			}
			pair, err = tx.Pairings().Get(c, instance, f.pair)
			if err != nil {
				return err
			}
			if len(payload) == 0 || len(request) == 0 || !bytes.Equal(record.Body.Payload, payload) || !bytes.Equal(pair.Event.RequestBody, request) {
				t.Fatal("caller changed evidence visible to the next check")
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
