//go:build linux || darwin

package composition

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/api/ownerhttps"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/bootstrap/config"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	peer "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func ownerTestTLS(t *testing.T, h *pairingHTTP) (config.OwnerHTTPS, *http.Client) {
	t.Helper()
	dir, e := filepath.EvalSymlinks(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	pub, sk, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: string(h.f.cfg.InstanceID)}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
	der, e := x509.CreateCertificate(rand.Reader, cert, cert, pub, sk)
	if e != nil {
		t.Fatal(e)
	}
	pk, e := x509.MarshalPKCS8PrivateKey(sk)
	if e != nil {
		t.Fatal(e)
	}
	defer clear(pk)
	o := config.OwnerHTTPS{ListenAddress: "127.0.0.1:0", CertificateFile: filepath.Join(dir, "cert"), PrivateKeyFile: filepath.Join(dir, "key")}
	cp := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if e = os.WriteFile(o.CertificateFile, cp, 0600); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(o.PrivateKeyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk}), 0600); e != nil {
		t.Fatal(e)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(cp)
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}}
	t.Cleanup(tr.CloseIdleConnections)
	return o, &http.Client{Transport: tr, Timeout: 25 * time.Second}
}
func ownerHTTPSClient(t *testing.T, h *pairingHTTP) (*http.Client, string) {
	t.Helper()
	o, client := ownerTestTLS(t, h)
	var e error
	var s *ownerhttps.Server
	if h.policyNode != nil {
		s, e = h.policyNode.StartOwnerHTTPS(context.Background(), o)
	} else {
		s, e = h.localNode.StartOwnerHTTPS(context.Background(), o)
	}
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() {
		c, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		s.Close(c)
	})
	return client, "https://" + s.Address()
}
func TestOwnerEndpointMatrixAndOriginalReceipt(t *testing.T) {
	f, q := taskFixture(t)
	ac, au := ownerHTTPSClient(t, f.a)
	bc, bu := ownerHTTPSClient(t, f.b)
	f.b.ownerClient, f.b.ownerURL = bc, bu
	q = deliverProtected(t, f, q)
	raw, sig := signOwnerTask(t, q)
	// A received the original W1 task on Unix and B on its remote TLS listener.
	// Re-send the exact same signed and sealed bytes in all four placements.
	for _, mode := range [][2]*http.Client{{nil, nil}, {ac, nil}, {nil, bc}, {ac, bc}} {
		f.a.ownerClient, f.a.ownerURL = mode[0], au
		f.b.ownerClient, f.b.ownerURL = mode[1], bu
		for _, h := range []*pairingHTTP{f.a, f.b} {
			if code, msg := h.taskPost(t, "submit", raw, sig, h.boxes[q.ID], nil); code != 200 {
				t.Fatal(code, string(msg))
			}
		}
	}
	bad := sig
	bad.Signature[0] ^= 1
	if code, _ := f.a.taskPost(t, "submit", raw, bad, f.a.boxes[q.ID], nil); code == 200 {
		t.Fatal("TLS bypassed Owner auth")
	}
	if code, _ := f.b.call(t, bc, "POST", "/v1/admin/tasks:submit", raw, sig, testWalletPassword(f.b), testRecovery(f.b)); code == 200 {
		t.Fatal("TLS allowed bare inputs")
	}
	if code, _ := f.b.call(t, bc, "POST", "/v1/admin/instance:unseal", raw, sig, ""); code != 404 {
		t.Fatal("remote instance management route", code)
	}
	a, b := nodesFor(f)
	runner := creationEndpoint(t, f, a, b, nil)
	if e := runner.Run(context.Background(), q.ID); e != nil {
		t.Fatal(e)
	}
	for _, h := range []*pairingHTTP{f.a, f.b} {
		v, state, r := storedCandidate(t, h, q)
		if state != core.WalletActive || v.ConfigID != r.OutcomeHash {
			t.Fatal("wrong activated config")
		}
		if code, _ := h.taskPost(t, "submit", raw, sig, h.boxes[q.ID], nil); code != 200 {
			t.Fatal("ack loss redelivery", code)
		}
		next, _, after := storedCandidate(t, h, q)
		if next != v || after != r {
			t.Fatal("redelivery re-executed S1")
		}
		cmd := peer.Command{Action: peer.TaskReceipt, Instance: h.f.cfg.InstanceID, Environment: q.Pair.Environment, PairingID: f.pair, WalletID: q.Wallet.WalletID, Version: 1, OperationID: "original-mixed-receipt", Payload: []byte(q.ID)}
		c, _ := canonicalcbor.NewPeeringCodec()
		body, _ := c.EncodePeerCommand(cmd)
		hash, _ := c.HashPeerCommand(cmd)
		proof := pairingProof(t, h.s, h.f, identity.ActionOwnerTaskRead, string(cmd.OperationID), hash)
		code, out := h.call(t, h.ownerClient, "POST", "/v1/admin/peer-control", body, proof, "")
		var receipt peer.Result
		if code != 200 || json.Unmarshal(out, &receipt) != nil || len(receipt.Receipt) == 0 || receipt.State != "CREATE_COMMITTED" {
			t.Fatal("remote signed receipt", code)
		}
		box := h.seal(t, q, "export", "", testRecovery(h))
		auth := exportTestProof(t, h, q, box)
		if code, out = h.taskPost(t, "export-backup", raw, sig, box, &auth); code != 200 || !bytes.Contains(out, []byte("\"package\"")) {
			t.Fatal("remote ciphertext export", code)
		}
	}
}

func TestAgentHTTPSRequiresClientAndServesOnlyAgent(t *testing.T) {
	f, _ := taskFixture(t)
	o, client := ownerTestTLS(t, f.a)
	o.ClientCAFile = o.CertificateFile
	cfg := f.a.f.cfg
	cfg.AgentHTTPS = o
	srv, e := NewAgentHTTPS(context.Background(), f.a.localNode, cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer srv.Close(context.Background())
	url := "https://" + srv.Address()
	if res, e := client.Get(url + "/v1/status"); e == nil {
		res.Body.Close()
		t.Fatal("accepted missing client identity")
	}
	cert, e := tls.LoadX509KeyPair(o.CertificateFile, o.PrivateKeyFile)
	if e != nil {
		t.Fatal(e)
	}
	tr := client.Transport.(*http.Transport).Clone()
	tr.TLSClientConfig.Certificates = []tls.Certificate{cert}
	defer tr.CloseIdleConnections()
	authenticated := &http.Client{Transport: tr, Timeout: 5 * time.Second}
	for path, want := range map[string]int{"/v1/status": 200, "/v1/admin/instance:unseal": 404} {
		res, e := authenticated.Get(url + path)
		if e != nil {
			t.Fatal(e)
		}
		res.Body.Close()
		if res.StatusCode != want {
			t.Fatalf("%s: got %d want %d", path, res.StatusCode, want)
		}
	}
}
