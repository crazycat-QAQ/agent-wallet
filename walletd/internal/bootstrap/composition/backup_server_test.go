//go:build linux || darwin

package composition

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	cc "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/localfs"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/sqlite"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	r "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/recovery"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func backupOwnerProof(t *testing.T, n r.Namespace, kind string, digest identity.MessageDigest) identity.SignedOwnerCommand {
	t.Helper()
	k := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{43}, 32))
	c, _ := cc.New()
	now := time.Now()
	op := hex.EncodeToString(digest[:])
	m := identity.OwnerCommand{Header: identity.MessageHeader{APIVersion: 1, Domain: identity.DomainOwnerCommand, Environment: n.Environment, Resource: identity.MessageResource{Kind: identity.ResourceWallet, InstanceID: n.Server, WalletID: n.Wallet}, Algorithm: identity.AlgorithmEd25519, KeyID: identity.IdentityKeyID(identity.IdentityPublicKey(k[32:])), CredentialVersion: 1, BodyType: identity.BodyType(kind), BodyHash: digest}, MessageID: op, Request: identity.RequestBinding{RequestID: op, IdempotencyKey: op}, CommandSequence: 1, IssuedAt: identity.MessageTime(now.Add(-time.Second).UnixMilli()), Expiry: identity.MessageTime(now.Add(4 * time.Minute).UnixMilli())}
	h, e := c.HashOwnerCommand(m)
	if e != nil {
		t.Fatal(e)
	}
	return identity.SignedOwnerCommand{Message: m, Signature: identity.MessageSignature(ed25519.Sign(k, h[:]))}
}
func backupTestLease(t *testing.T, f *keyRuntimeFixtureConfig) secret.InstanceUnlockLease {
	t.Helper()
	l, e := f.keys.InstanceLocker().Unseal(context.Background(), f.cfg.InstanceID, secret.UnlockRequest{Password: managementTestSecret(t, "CANARY-local-node-password"), Policy: secret.UnlockPolicy{Duration: 5 * time.Minute, Purposes: []secret.SecretPurpose{secret.PurposeDeviceAudit, secret.PurposeInstanceAuthentication, secret.PurposeMTLS}}})
	if e != nil {
		t.Fatal(e)
	}
	return l
}
func TestBackupRoleRestartAndRegistration(t *testing.T) {
	db, f := namedNodeFixture(t, core.RoleBackup, "S")
	ctx := context.Background()
	lease := backupTestLease(t, f)
	s, e := newBackupServer(ctx, db, f.keys, f.cfg, lease)
	if e != nil {
		t.Fatal(e)
	}
	_, af := namedNodeFixture(t, core.RoleLocal, "A")
	av, _ := af.keys.InspectIdentity(ctx)
	n := r.Namespace{Server: "S", Source: "A", Role: core.RoleLocal, Environment: "test", Wallet: "W1", KeyRef: "K1"}
	grant := r.Registration{Namespace: n, Device: av.Device, Version: 1}
	post := func(h http.Handler, path string, g r.Register) int {
		raw, _ := json.Marshal(g)
		w := httptest.NewRecorder()
		req := httptest.NewRequest("POST", path, bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		h.ServeHTTP(w, req)
		return w.Code
	}
	signed := r.Register{Grant: grant, Proof: backupOwnerProof(t, n, "backup.register.v1", grant.Digest())}
	if code := post(s, "/v1/backup/register", signed); code != 200 {
		t.Fatal("register", code)
	}
	if code := post(s, "/v1/transactions:prepare", signed); code != 404 {
		t.Fatal("unexpected Agent surface")
	}
	if e = f.keys.Close(ctx); e != nil {
		t.Fatal(e)
	}
	if e = db.Close(ctx); e != nil {
		t.Fatal(e)
	}
	opts := sqlite.Options{Directory: localfs.Options{Path: f.cfg.DataDirectory, ExistingOnly: true, DevelopmentMode: true}}
	if foreign, e := sqlite.Open(ctx, opts); e == nil {
		foreign.Close(ctx)
		t.Fatal("ordinary wallet opened backup store")
	}
	db, e = sqlite.OpenBackup(ctx, opts)
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close(ctx)
	f.keys, e = NewKeyRuntime(db, "S", f.cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer f.keys.Close(ctx)
	s, e = newBackupServer(ctx, db, f.keys, f.cfg, backupTestLease(t, f))
	if e != nil {
		t.Fatal(e)
	}
	if code := post(s, "/v1/backup/register", signed); code != 200 {
		t.Fatal("retry after restart", code)
	}
	renewed := r.Register{Grant: grant, Proof: backupOwnerProof(t, n, "backup.register.v1", grant.Digest())}
	if renewed.Proof == signed.Proof || post(s, "/v1/backup/register", renewed) != 200 {
		t.Fatal("a newly signed identical grant must confirm the original registration")
	}
	changed := grant
	changed.Revoked = true
	if post(s, "/v1/backup/register", r.Register{Grant: changed, Proof: backupOwnerProof(t, n, "backup.register.v1", changed.Digest())}) == 200 {
		t.Fatal("same-version change accepted")
	}
	grant.Version++
	grant.Revoked = true
	if code := post(s, "/v1/backup/register", r.Register{Grant: grant, Proof: backupOwnerProof(t, n, "backup.register.v1", grant.Digest())}); code != 200 {
		t.Fatal("revoke", code)
	}
	if code := post(s, "/v1/backup/register", signed); code == 200 {
		t.Fatal("revoked grant replayed")
	}
}
