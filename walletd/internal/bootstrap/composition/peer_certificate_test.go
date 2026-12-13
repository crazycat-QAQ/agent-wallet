//go:build linux || darwin

package composition

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"encoding/json"
	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	crypt "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/peertls"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	base "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"testing"
	"time"
)

func makeApprovedPair(t *testing.T, s storage.UnitOfWork, f, other *keyRuntimeFixtureConfig, prefix string) string {
	t.Helper()
	engine, e := newPairingSessions(s, f.keys, f.cfg)
	if e != nil {
		t.Fatal(e)
	}
	lease := pairingUnlock(t, f)
	c, _ := canonical.NewPairingCodec()
	devices := base.Devices{Local: pairingDevice(t, f), Policy: pairingDevice(t, other)}
	if f.cfg.NodeRole == core.RolePolicy {
		devices = base.Devices{Local: pairingDevice(t, other), Policy: pairingDevice(t, f)}
	}
	d := base.DraftBody{Environment: f.cfg.Environment, Instance: f.cfg.InstanceID, OperationID: core.OperationID(prefix + "-prepare"), Devices: devices, LifetimeSeconds: 300}
	h, _ := c.HashPairingDraft(d)
	v, e := engine.Prepare(context.Background(), lease, base.DraftRequest{Body: d, Proof: pairingProof(t, s, f, identity.ActionPairingDraft, string(d.OperationID), h)})
	if e != nil {
		t.Fatal(e)
	}
	a, e := c.DecodePairingAuthorization(v.Authorization)
	if e != nil {
		t.Fatal(e)
	}
	ah, _ := c.HashPairingAuthorization(a)
	if _, e = engine.Authorize(context.Background(), lease, base.AuthorizationRequest{Body: a, Proof: pairingProof(t, s, f, identity.ActionPairingAuthorize, prefix+"-approve", ah)}); e != nil {
		t.Fatal(e)
	}
	return v.PairingID
}
func certificateMaterials(t *testing.T, s storage.UnitOfWork, f *keyRuntimeFixtureConfig) *peertls.Materials {
	t.Helper()
	c, _ := canonical.NewPeeringCodec()
	p, _ := canonical.NewPairingCodec()
	id, _ := canonical.New()
	sig, _ := crypt.New(id)
	m, e := peertls.New(peertls.Dependencies{Store: s, Keys: f.keys.Instances(), Devices: f.keys.Devices(), Cipher: newEnvelopeCipher(), Codec: c, Pairs: p, Identity: id, Signatures: sig, Entropy: newEntropySource(), Now: func() time.Time { return time.Now().UTC() }})
	if e != nil {
		t.Fatal(e)
	}
	return m
}
func TestPeerCertificateEncryptedIndependentAndRevocable(t *testing.T) {
	a, af := namedNodeFixture(t, core.RoleLocal, "tls-local")
	_, bf := namedNodeFixture(t, core.RolePolicy, "tls-policy")
	pair := makeApprovedPair(t, a, af, bf, "tls")
	client := startPairingHTTP(t, a, af)
	client.unseal(t)
	c, _ := canonical.NewPeeringCodec()
	q := model.Command{Action: model.CertificateIssue, Environment: af.cfg.Environment, Instance: af.cfg.InstanceID, PairingID: pair, OperationID: "tls-certificate", Version: 1}
	raw, _ := c.EncodePeerCommand(q)
	hash, _ := c.HashPeerCommand(q)
	proof := pairingProof(t, a, af, identity.ActionPeerCertificate, string(q.OperationID), hash)
	code, body := client.call(t, client.client, "POST", "/v1/admin/peer-control", raw, proof, "")
	if code != 200 {
		t.Fatal(code, string(body))
	}
	var result model.Result
	if e := json.Unmarshal(body, &result); e != nil || result.State != "CERTIFICATE_READY" || len(result.Payload) == 0 {
		t.Fatal(e)
	}
	code, retry := client.call(t, client.client, "POST", "/v1/admin/peer-control", raw, proof, "")
	if code != 200 || !bytes.Equal(body, retry) {
		t.Fatal("certificate retry regenerated key")
	}
	var stored model.SignedRecord
	e := a.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
		var e error
		stored, e = tx.Peering().Get(tx.Context(), af.cfg.InstanceID, model.CertificateRecord, pair)
		return e
	})
	if e != nil {
		t.Fatal(e)
	}
	var cert model.Certificate
	if e = json.Unmarshal(stored.Body.Payload, &cert); e != nil {
		t.Fatal(e)
	}
	if !bytes.Equal(cert.DER, result.Payload) {
		t.Fatal("certificate mismatch")
	}
	var grant base.Authorization
	if e = a.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
		r, e := tx.Pairings().Get(tx.Context(), af.cfg.InstanceID, pair)
		grant = r.Event.Checkpoint.Session.Authorization
		return e
	}); e != nil {
		t.Fatal(e)
	}
	remoteIdentity, e := bf.keys.InspectIdentity(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	verifier := certificateMaterials(t, a, af)
	if _, e = verifier.Verify(context.Background(), cert.DER, grant, remoteIdentity.Device); e != nil {
		t.Fatal("valid attested certificate rejected", e)
	}
	changed := grant
	changed.Environment = "other"
	if _, e = verifier.Verify(context.Background(), cert.DER, changed, remoteIdentity.Device); e == nil {
		t.Fatal("cross-environment TLS identity accepted")
	}
	badDER := append([]byte(nil), cert.DER...)
	badDER[len(badDER)-1] ^= 1
	if _, e = verifier.Verify(context.Background(), badDER, grant, remoteIdentity.Device); e == nil {
		t.Fatal("forged certificate accepted")
	}
	var sourceBytes []byte
	e = a.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
		env, _, e := tx.Secrets().Get(tx.Context(), cert.Secret)
		sourceBytes = env.Ciphertext
		return e
	})
	if e != nil || len(sourceBytes) < 32 {
		t.Fatal("TLS seed not encrypted", e)
	}
	lease := pairingUnlock(t, af)
	materials := certificateMaterials(t, a, af)
	identityHandle, e := materials.Open(context.Background(), lease, cert)
	if e != nil {
		t.Fatal(e)
	}
	defer identityHandle.Destroy()
	message := []byte("TLS test transcript")
	signature, e := identityHandle.Signer().Sign(nil, message, crypto.Hash(0))
	if e != nil || !ed25519.Verify(identityHandle.Signer().Public().(ed25519.PublicKey), message, signature) {
		t.Fatal("TLS signer failed", e)
	}
	if e = af.keys.InstanceLocker().Seal(context.Background(), af.cfg.InstanceID); e != nil {
		t.Fatal(e)
	}
	if _, e = identityHandle.Signer().Sign(nil, message, crypto.Hash(0)); e == nil {
		t.Fatal("TLS private work survived seal")
	}
	if peertls.Fingerprint(cert.DER) == "" {
		t.Fatal("empty fingerprint")
	}
}
