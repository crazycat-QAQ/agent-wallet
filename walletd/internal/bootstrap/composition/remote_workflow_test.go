//go:build linux || darwin

package composition

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	cc "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/backupserver"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/sqlite"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/management"
	p "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	r "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/recovery"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type remoteFixture struct {
	unsealService func(*testing.T)
	store         *sqlite.Store
	dataDirectory string
	offline       atomic.Bool
	server        *httptest.Server
	ep            r.Endpoint
	fetch         atomic.Int32
	drop          atomic.Bool
	first         chan r.Receipt
	registered    atomic.Bool
}

func newRemoteFixture(t *testing.T) *remoteFixture {
	t.Helper()
	db, sf := namedNodeFixture(t, core.RoleBackup, "S")
	f := &remoteFixture{store: db, dataDirectory: sf.cfg.DataDirectory, first: make(chan r.Receipt, 1)}
	var service atomic.Pointer[backupserver.Server]
	f.unsealService = func(t *testing.T) {
		t.Helper()
		h, err := newBackupServer(context.Background(), db, sf.keys, sf.cfg, backupTestLease(t, sf))
		if err != nil {
			t.Fatal(err)
		}
		service.Store(h)
	}
	f.unsealService(t)
	f.drop.Store(true)
	peerRead := make(chan struct{})
	var peerReady sync.Once
	handler := http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		if f.offline.Load() {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		h := service.Load()
		if q.URL.Path != "/v1/backup/access" {
			h.ServeHTTP(w, q)
			return
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, q)
		var res r.Response
		if rec.Code == 200 && json.Unmarshal(rec.Body.Bytes(), &res) == nil {
			if res.Package != nil && res.Receipt.Object.Source == "sign-policy" {
				peerReady.Do(func() { close(peerRead) })
			}
			if res.Package == nil && res.Receipt.Object.Source == "sign-local" && f.drop.CompareAndSwap(true, false) {
				f.first <- res.Receipt
				select {
				case <-peerRead:
				case <-q.Context().Done():
				} // Discard the response after the real handler committed.
				conn, _, e := w.(http.Hijacker).Hijack()
				if e == nil {
					conn.Close()
				}
				return
			}
			if res.Package != nil && res.Receipt.Object.Source == "sign-local" && f.registered.Load() {
				f.fetch.Add(1)
			}
		}
		w.WriteHeader(rec.Code)
		w.Write(rec.Body.Bytes())
	})
	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	f.server = srv
	pin := sha256.Sum256(srv.Certificate().Raw)
	f.ep = r.Endpoint{URL: srv.URL, CertificateSHA256: hex.EncodeToString(pin[:]), Service: service.Load().Identity, GrantVersion: 1}
	return f
}
func (f *remoteFixture) register(t *testing.T, h *keyRuntimeFixtureConfig, revoked bool) {
	t.Helper()
	v, e := h.keys.InspectIdentity(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	f.enroll(t, v.Device, revoked)
}
func (f *remoteFixture) enroll(t *testing.T, d identity.DeviceIdentity, revoked bool) {
	t.Helper()
	n := r.Namespace{Server: "S", Environment: "test", Source: d.InstanceID, Role: d.NodeRole, Wallet: "W1", KeyRef: "K1"}
	g := r.Registration{Namespace: n, Device: d, Version: 1, Revoked: revoked}
	if revoked {
		g.Version = 2
	}
	raw, _ := json.Marshal(r.Register{Grant: g, Proof: backupOwnerProof(t, n, "backup.register.v1", g.Digest())})
	resp, e := f.server.Client().Post(f.server.URL+"/v1/backup/register", "application/json", bytes.NewReader(raw))
	if e != nil {
		t.Fatal(e)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatal("register status", resp.StatusCode)
	}
}
func (f *remoteFixture) configure(t *testing.T, af, bf *keyRuntimeFixtureConfig) core.BackupDestinations {
	both := f.ep
	both.LocalAlso = true
	af.cfg.BackupEndpoints = []r.Endpoint{both, f.ep}
	bf.cfg.BackupEndpoints = []r.Endpoint{f.ep}
	f.register(t, af, false)
	f.register(t, bf, false)
	return core.BackupDestinations{Local: both.ID(), Policy: f.ep.ID()}
}
func (f *remoteFixture) manifest(t *testing.T, h *pairingHTTP, w core.WalletID, id string) r.Metadata {
	t.Helper()
	c, _ := cc.NewManagementCodec()
	b := m.Body{Action: m.BackupList, Environment: "test", Instance: h.f.cfg.InstanceID, Wallet: w, Operation: "export-manifest", Limit: 10}
	raw, e := c.EncodeManagement(b)
	if e != nil {
		t.Fatal(e)
	}
	digest, _ := c.HashManagement(b)
	proof := pairingProofIssued(t, h.s, h.f, b.Action, string(b.Operation), digest, time.Now().Add(-time.Second), b.Resource())
	code, out := h.call(t, h.client, "POST", "/v1/admin/wallets/"+string(w)+":list-backups", raw, proof, "")
	var list m.Result
	if code != 200 || json.Unmarshal(out, &list) != nil {
		t.Fatal("manifest", code, string(out))
	}
	for _, item := range list.Backups {
		if item.PackageID == id {
			var row struct {
				Package    r.Metadata
				Activation json.RawMessage
			}
			if json.Unmarshal(item.Manifest, &row) != nil || row.Package.Validate() != nil || row.Package.Placement.Receipt.Object.Server != f.ep.Service.InstanceID || len(row.Activation) == 0 {
				t.Fatal("incomplete manifest")
			}
			return row.Package
		}
	}
	t.Fatal("missing manifest entry")
	return r.Metadata{}
}
func (f *remoteFixture) generations(t *testing.T, old *peerPairFixture, q p.OwnerTask, link interface {
	RunRefresh(context.Context, string) error
}) {
	c := storage.PeerAdmission(context.Background())
	ref := core.WalletRef{InstanceID: old.a.f.cfg.InstanceID, WalletID: q.Wallet.WalletID}
	var pkg string
	if e := old.a.s.WithinTransaction(c, func(tx storage.TxPorts) error {
		v, e := tx.MPCConfigs().Active(tx.Context(), ref)
		pkg = hex.EncodeToString(v.Backup[:])
		return e
	}); e != nil {
		t.Fatal(e)
	}
	profile := q.Destinations.For(core.RoleLocal)
	var verified string
	f.offline.Store(true)
	awaitMaintenance(t, old.a, "backup-health", func(tx storage.TxPorts) (bool, error) {
		v, e := tx.Recovery().Check(tx.Context(), ref, "backup", pkg)
		verified = v.VerifiedAt
		return e == nil && verified != "" && v.State != "HEALTHY" && v.Locations["local"] == "READABLE" && v.Locations[profile] != "" && v.Locations[profile] != "READABLE", e
	})
	f.offline.Store(false)
	awaitMaintenance(t, old.a, "backup-health", func(tx storage.TxPorts) (bool, error) {
		v, e := tx.Recovery().Check(tx.Context(), ref, "backup", pkg)
		return v.State == "HEALTHY" && v.VerifiedAt == verified && v.Locations[profile] == "READABLE", e
	})
	for _, label := range []string{"C1-to-C2", "C2-to-C3"} {
		var mat [32]byte
		for i, h := range []*pairingHTTP{old.a, old.b} {
			ref := core.WalletRef{InstanceID: h.f.cfg.InstanceID, WalletID: q.Wallet.WalletID}
			if e := h.s.WithinTransaction(c, func(tx storage.TxPorts) error {
				v, e := tx.MPCConfigs().Active(tx.Context(), ref)
				if e != nil {
					return e
				}
				if i == 1 && mat != v.Config {
					return core.ErrScopeMismatch
				}
				mat = v.Config
				return nil
			}); e != nil {
				t.Fatal(e)
			}
			unlockActiveTestWallet(t, h, q, mat, "unlock-"+label)
		}
		id := approveRefresh(t, old, q, mat, mat, label)
		if e := link.RunRefresh(c, id); e != nil {
			t.Fatal(label, e)
		}
	}
}

func TestRemoteHDRequiresConfiguredServer(t *testing.T) {
	srv := newRemoteFixture(t)
	srv.drop.Store(false)
	f := newManagementFixture(t, func(cfg *keyRuntimeFixtureConfig) { cfg.cfg.BackupEndpoints = []r.Endpoint{srv.ep} })
	staged := f.stage(t, "remote-hd")
	v, e := f.cfg.keys.InspectIdentity(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	w := staged.Wallet
	n := r.Namespace{Environment: "test", Server: "S", Source: f.cfg.cfg.InstanceID, Role: core.RoleLocal, Wallet: w.WalletID, KeyRef: w.KeyRef}
	g := r.Registration{Namespace: n, Device: v.Device, Version: 1}
	wire, _ := json.Marshal(r.Register{Grant: g, Proof: backupOwnerProof(t, n, "backup.register.v1", g.Digest())})
	resp, e := srv.server.Client().Post(srv.server.URL+"/v1/backup/register", "application/json", bytes.NewReader(wire))
	if e != nil {
		t.Fatal(e)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatal("HD grant", resp.StatusCode)
	}
	b := f.body(m.Backup, "remote-hd-backup", w)
	b.InputID = "remote-backup-input-00000000000001"
	b.BackupProfile = srv.ep.ID()
	q := f.request(t, b)
	input := m.Input{Password: f.password, RecoveryKey: f.recovery}
	out, e := f.n.management.Backup(context.Background(), q, input)
	if e != nil {
		t.Fatal(e)
	}
	if len(out.Package) == 0 {
		t.Fatal("missing encrypted HD package")
	}
	srv.server.Close()
	if _, e = f.n.management.Backup(context.Background(), q, input); e == nil {
		t.Fatal("unreachable required S silently downgraded")
	}
}
