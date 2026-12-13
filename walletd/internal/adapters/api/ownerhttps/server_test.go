//go:build linux || darwin

package ownerhttps

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestTLSAndOptionalClientCertificate(t *testing.T) {
	dir, e := filepath.EvalSymlinks(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	pub, sk, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test Owner CA"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, e := x509.CreateCertificate(rand.Reader, ca, ca, pub, sk)
	if e != nil {
		t.Fatal(e)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(caPEM)
	issue := func(id int64, usage x509.ExtKeyUsage) ([]byte, []byte) {
		pub, priv, e := ed25519.GenerateKey(rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		v := &x509.Certificate{SerialNumber: big.NewInt(id), NotBefore: ca.NotBefore, NotAfter: ca.NotAfter, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage}}
		raw, e := x509.CreateCertificate(rand.Reader, v, ca, pub, sk)
		if e != nil {
			t.Fatal(e)
		}
		pk, e := x509.MarshalPKCS8PrivateKey(priv)
		if e != nil {
			t.Fatal(e)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk})
	}
	cert, key := issue(2, x509.ExtKeyUsageServerAuth)
	cc, ck := issue(3, x509.ExtKeyUsageClientAuth)
	clientCert, e := tls.X509KeyPair(cc, ck)
	if e != nil {
		t.Fatal(e)
	}
	save := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		if e := os.WriteFile(p, b, 0600); e != nil {
			t.Fatal(e)
		}
		return p
	}
	certFile, keyFile, caFile := save("cert", cert), save("key", key), save("ca", caPEM)
	for _, trust := range []string{"", caFile} {
		s, e := Start(context.Background(), "127.0.0.1:0", certFile, keyFile, trust, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.TLS == nil || r.TLS.Version != tls.VersionTLS13 {
				t.Error("missing TLS 1.3")
			}
			w.WriteHeader(204)
		}))
		if e != nil {
			t.Fatal(e)
		}
		for _, present := range []bool{false, true} {
			cfg := &tls.Config{RootCAs: roots}
			if present {
				cfg.Certificates = []tls.Certificate{clientCert}
			}
			tr := &http.Transport{TLSClientConfig: cfg}
			c := &http.Client{Transport: tr, Timeout: 5 * time.Second}
			resp, e := c.Get("https://" + s.Address())
			if resp != nil {
				resp.Body.Close()
			}
			tr.CloseIdleConnections()
			if (e == nil) != (trust == "" || present) {
				t.Fatal("unexpected TLS client admission")
			}
		}
		if e = s.Close(context.Background()); e != nil {
			t.Fatal(e)
		}
	}
	if e = os.Chmod(keyFile, 0644); e != nil {
		t.Fatal(e)
	}
	s, e := Start(context.Background(), "127.0.0.1:0", certFile, keyFile, "", http.NotFoundHandler())
	if e == nil {
		s.Close(context.Background())
		t.Fatal("readable private key accepted")
	}
}
