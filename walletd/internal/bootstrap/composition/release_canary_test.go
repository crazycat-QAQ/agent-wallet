//go:build linux || darwin

package composition

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"database/sql"
	"debug/buildinfo"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/localfs"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/sqlite"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/mpc"
	"github.com/crazycat-QAQ/agent-wallet/walletd/tests/canary"
	"github.com/fxamacker/cbor/v2"
)

func TestReleaseW1SecretSurfaces(t *testing.T) { runMPCSign(t, true, "release-canary") }

type captureLog struct {
	mu   sync.Mutex
	data bytes.Buffer
}

func (l *captureLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.data.Write(p)
}
func (l *captureLog) snapshot() []byte {
	l.mu.Lock()
	defer l.mu.Unlock()
	return bytes.Clone(l.data.Bytes())
}

type releaseCanary struct {
	completed []<-chan *processProbe
	shares    []*canary.Scanner
	scan      *canary.Scanner
	remote    *remoteFixture
	logs      [2]captureLog
	snapshots map[string][]byte
	sig       []byte
}

func newReleaseCanary(t *testing.T) *releaseCanary {
	s := &releaseCanary{scan: canary.New(t), remote: newRemoteFixture(t), snapshots: map[string][]byte{}}
	s.remote.drop.Store(false)
	t.Cleanup(func() {
		clear(s.sig)
		for _, b := range s.snapshots {
			clear(b)
		}
	})
	return s
}
func (s *releaseCanary) configure(t *testing.T, a, b *keyRuntimeFixtureConfig) core.BackupDestinations {
	both := s.remote.ep
	both.LocalAlso = true
	for i, h := range []*keyRuntimeFixtureConfig{a, b} {
		h.cfg.BackupEndpoints = append(h.cfg.BackupEndpoints, both)
		h.cfg.Logger = slog.New(slog.NewJSONHandler(&s.logs[i], nil))
		s.remote.register(t, h, false)
	}
	return core.BackupDestinations{Local: both.ID(), Policy: both.ID()}
}
func (s *releaseCanary) configs(t *testing.T, f *peerPairFixture, id identity.MessageDigest) {
	t.Helper()
	s.scan.Add(t, "instance-password", []byte("CANARY-local-node-password"))
	s.scan.Add(t, "owner-test-seed", bytes.Repeat([]byte{f.a.f.ownerSeed}, 32))
	s.scan.Add(t, "agent-test-seed", bytesRepeat(t))
	for _, h := range []*pairingHTTP{f.a, f.b} {
		role := string(h.f.cfg.NodeRole)
		s.scan.Add(t, role+"-recovery-key", testRecovery(h))
		ref := core.WalletRef{InstanceID: h.f.cfg.InstanceID, WalletID: "W1"}
		err := testConfigReader(h)(t.Context(), ref, id, func(_ context.Context, _ mpc.ConfigScope, _ identity.MessageDigest, blob secret.SecretBytes) error {
			return blob.Use(func(raw []byte) error {
				s.scan.Add(t, role+"-full-config", raw)
				// The v1 Config envelope contains the version and ten length-prefixed bindings before native CBOR.
				prefix := []byte("agent-wallet/taurus-cmp-config\x00")
				rest, ok := bytes.CutPrefix(raw, prefix)
				if !ok || len(rest) < 4 {
					return fmt.Errorf("Config envelope")
				}
				rest = rest[4:]
				for range 10 {
					if len(rest) < 2 {
						return fmt.Errorf("short Config binding")
					}
					n := int(binary.BigEndian.Uint16(rest))
					if n > len(rest)-2 {
						return fmt.Errorf("invalid Config binding length")
					}
					rest = rest[n+2:]
				}
				var fields struct{ ECDSA, ElGamal, P, Q []byte }
				if err := cbor.Unmarshal(rest, &fields); err != nil {
					return err
				}
				for name, v := range map[string][]byte{"ecdsa-share": fields.ECDSA, "elgamal-share": fields.ElGamal, "paillier-p": fields.P, "paillier-q": fields.Q} {
					s.scan.Add(t, role+"-"+name, v)
					clear(v)
				}
				return nil
			})
		})
		if err != nil {
			t.Fatal("could not register active Config canaries", role, err)
		}
	}
}

// Each real CMP participant writes to its own scanner during the online rounds.
func (s *releaseCanary) watchShare(t *testing.T, signer mpc.Protocol) mpc.Protocol {
	scan := canary.New(t)
	done := make(chan *processProbe, 1)
	s.completed = append(s.completed, done)
	return protocolFunc(func(c context.Context, d m.Descriptor, w mpc.MessageIO) (mpc.Result, error) {
		probe := &processProbe{MessageIO: w, t: t, scan: scan}
		result, err := signer.Execute(c, d, probe)
		done <- probe
		return result, err
	})
}
func (s *releaseCanary) check(t *testing.T, name string, data []byte) {
	t.Helper()
	s.scan.Check(t, name, data)
	for _, scan := range s.shares {
		scan.Check(t, name, data)
	}
}

func (s *releaseCanary) signature(t *testing.T, sig []byte) {
	s.sig = bytes.Clone(sig)
	s.scan.Add(t, "R9-signature", sig)
	s.scan.Add(t, "R9-signature-r", sig[:32])
	s.scan.Add(t, "R9-signature-s", sig[32:64])
}
func (s *releaseCanary) file(t *testing.T, label, path string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil || len(data) == 0 {
		t.Fatal("missing required surface", label, err)
	}
	s.snapshots[label] = data
}

// A real read-only SQLite snapshot prevents recycling these WAL frames before
// the test can sample them. Walletd's connections and durability settings stay intact.
func retainCanaryWAL(t *testing.T, dir string) func() {
	t.Helper()
	u := url.URL{Scheme: "file", Path: filepath.Join(dir, localfs.DatabaseFileName), RawQuery: "mode=ro"}
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		t.Fatal(err)
	}
	tx, err := db.BeginTx(t.Context(), &sql.TxOptions{ReadOnly: true})
	if err != nil {
		db.Close()
		t.Fatal(err)
	}
	stop := sync.OnceFunc(func() { _ = tx.Rollback(); _ = db.Close() })
	t.Cleanup(stop)
	var tables int
	if err := tx.QueryRow("SELECT count(*) FROM sqlite_schema").Scan(&tables); err != nil || tables == 0 {
		t.Fatal("could not retain WAL read snapshot", err)
	}
	return stop
}

func (s *releaseCanary) capture(t *testing.T, phase string, f *peerPairFixture, request string, a, b *sqlite.Store) {
	t.Helper()
	s.file(t, phase+"/S/db", filepath.Join(s.remote.dataDirectory, localfs.DatabaseFileName))
	trace := sha256.Sum256([]byte("walletd/request-trace/v1\x00" + request))
	traceID := hex.EncodeToString(trace[:16])
	packages, err := os.ReadDir(s.remote.dataDirectory + ".recovery-packages")
	if err != nil || len(packages) != 2 {
		t.Fatal("S expected both registered packages", err)
	}
	for i, h := range []*pairingHTTP{f.a, f.b} {
		label := phase + "/" + string(h.f.cfg.NodeRole)
		dir := h.f.cfg.DataDirectory
		s.file(t, label+"/db", filepath.Join(dir, localfs.DatabaseFileName))
		s.file(t, label+"/wal", filepath.Join(dir, localfs.DatabaseFileName+"-wal"))
		wal := s.snapshots[label+"/wal"]
		if len(wal) <= 56 || (binary.BigEndian.Uint32(wal)&^1) != 0x377f0682 {
			t.Fatal("no WAL frames", label)
		}
		s.file(t, label+"/shm", filepath.Join(dir, localfs.DatabaseFileName+"-shm"))
		entries, err := os.ReadDir(dir + ".recovery-packages")
		if err != nil || len(entries) != 1 {
			t.Fatal("expected one sealed C1 package", label, err)
		}
		name := entries[0].Name()
		s.file(t, label+"/local-package", filepath.Join(dir+".recovery-packages", name))
		s.file(t, label+"/S-package", filepath.Join(s.remote.dataDirectory+".recovery-packages", name))
		if !bytes.Equal(s.snapshots[label+"/local-package"], s.snapshots[label+"/S-package"]) {
			t.Fatal("S package mismatch", label)
		}
		{
			db := []*sqlite.Store{a, b}[i]
			id, err := db.Backup(t.Context())
			if err != nil {
				t.Fatal("SQLite backup", label, err)
			}
			s.file(t, label+"/db-backup", filepath.Join(filepath.Dir(dir), "snapshots", string(id), localfs.DatabaseFileName))
		}
		resp, err := h.client.Get("http://unix/metrics")
		if err != nil {
			t.Fatal("metrics", label, err)
		}
		metric, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || resp.StatusCode != 200 || !bytes.Contains(metric, []byte("walletd_operations_total")) {
			t.Fatal("missing metrics", label)
		}
		s.snapshots[label+"/metrics"] = metric
		log := s.logs[i].snapshot()
		s.snapshots[label+"/logs"] = log
		var traces bytes.Buffer
		for _, line := range bytes.Split(bytes.TrimSpace(log), []byte{'\n'}) {
			var row struct{ Trace string }
			if err := json.Unmarshal(line, &row); err != nil {
				t.Fatal("invalid structured log", label)
			}
			if row.Trace == traceID {
				traces.Write(line)
				traces.WriteByte('\n')
			}
		}
		if traces.Len() == 0 {
			t.Fatal("no R9 trace", label)
		}
		s.snapshots[label+"/trace"] = traces.Bytes()
	}
}
func (s *releaseCanary) finish(t *testing.T, raw []byte) {
	t.Helper()
	for _, done := range s.completed {
		select {
		case probe := <-done:
			if !probe.final {
				t.Fatal("missing online signature share")
			}
			s.shares = append(s.shares, probe.scan)
		case <-time.After(5 * time.Second):
			t.Fatal("original signer did not finish")
		}
	}
	s.scan.Add(t, "R9-signed-transaction", raw)
	for name, data := range s.snapshots {
		s.check(t, name, data)
		t.Logf("scan surface=%s bytes=%d", name, len(data))
	}
	t.Run("crash", func(t *testing.T) {
		binary := os.Getenv("WALLETD_RELEASE_CRASH_FIXTURE")
		if binary == "" {
			t.Skip("supply the bootstrap/command test binary for the release crash drill")
		}
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, binary, "-test.run=^TestWalletdCrashWithResidentCanaryDisablesCoreDump$")
		cmd.Dir = t.TempDir()
		cmd.Env = append(os.Environ(), "AW_CH10_CORE_FIXTURE=1")
		cmd.Stdin = bytes.NewReader(s.sig[:64])
		out, err := cmd.CombinedOutput()
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.Sys().(syscall.WaitStatus).Signal() != syscall.SIGABRT || !bytes.Contains(out, []byte("core guard active")) {
			t.Fatal("fixture did not reach protected SIGABRT")
		}
		s.check(t, "W1 crash diagnostics", out)
		entries, err := os.ReadDir(cmd.Dir)
		if err != nil || len(entries) != 0 {
			t.Fatal("unexpected crash artifact", err)
		}
		t.Logf("scan surface=crash-diagnostics bytes=%d core-files=0", len(out))
	})
	t.Run("distribution", func(t *testing.T) {
		root := os.Getenv("WALLETD_RELEASE_PACKAGE_DIR")
		if root == "" {
			t.Skip("supply the four release archives")
		}
		files, err := os.ReadDir(root)
		if err != nil || len(files) != 4 {
			t.Fatal("release inventory", err)
		}
		for _, target := range []string{"darwin-amd64", "darwin-arm64", "linux-amd64", "linux-arm64"} {
			name := "walletd-" + target + ".tar.gz"
			archive, err := os.ReadFile(filepath.Join(root, name))
			if err != nil {
				t.Fatal(err)
			}
			gz, err := gzip.NewReader(bytes.NewReader(archive))
			if err != nil {
				t.Fatal(err)
			}
			payload, err := io.ReadAll(gz)
			gz.Close()
			if err != nil {
				t.Fatal(err)
			}
			tr := tar.NewReader(bytes.NewReader(payload))
			h, err := tr.Next()
			if err != nil || h.Name != "walletd" || h.Typeflag != tar.TypeReg || h.Size == 0 || h.Mode&0111 == 0 {
				t.Fatal("invalid archive layout", target)
			}
			exe, err := io.ReadAll(tr)
			if err != nil {
				t.Fatal("read candidate", target, err)
			}
			info, err := buildinfo.Read(bytes.NewReader(exe))
			if err != nil || info.Path != "github.com/crazycat-QAQ/agent-wallet/walletd/cmd/walletd" {
				t.Fatal("unexpected executable", target, err)
			}
			settings := map[string]string{}
			for _, v := range info.Settings {
				settings[v.Key] = v.Value
			}
			if settings["GOOS"]+"-"+settings["GOARCH"] != target || settings["CGO_ENABLED"] != "0" {
				t.Fatal("wrong candidate target", target)
			}
			// Earlier candidates contain only walletd. The final distribution also
			// carries both license documents, verified against the source checkout.
			next, err := tr.Next()
			if err == nil {
				for _, doc := range []struct{ name, source string }{{"LICENSE", "../../../../LICENSE"}, {"THIRD_PARTY_NOTICES.md", "../../../THIRD_PARTY_NOTICES.md"}} {
					if err != nil || next.Name != doc.name || next.Typeflag != tar.TypeReg {
						t.Fatal("unexpected license member", target, doc.name)
					}
					want, e := os.ReadFile(doc.source)
					if e != nil {
						t.Fatal(e)
					}
					got, e := io.ReadAll(tr)
					if e != nil || !bytes.Equal(got, want) {
						t.Fatal("license content mismatch", target, doc.name)
					}
					next, err = tr.Next()
				}
			}
			if err != io.EOF {
				t.Fatal("unexpected archive member", target)
			}
			s.check(t, name, archive)
			s.check(t, name+"/unpacked", payload)
			t.Logf("scan surface=distribution/%s bytes=%d sha256=%x", target, len(archive), sha256.Sum256(archive))
		}
	})
}
