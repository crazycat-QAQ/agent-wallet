//go:build linux || darwin

package command

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	startupconfig "github.com/crazycat-QAQ/agent-wallet/walletd/internal/bootstrap/config"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

const commandTestPassword = "CANARY-command-password-1"

type commandFixture struct {
	cfg                     startupconfig.Config
	configPath, requestPath string
	request                 identitymodel.InstanceIdentityInitRequest
}

func newCommandFixture(t *testing.T, role domaincore.NodeRole) commandFixture {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg := startupconfig.Config{NodeRole: role, InstanceID: "command-instance", Environment: "test", MinimumOwnerVersion: 1, DataDirectory: filepath.Join(root, "instance"), LogLevel: "info", DevelopmentMode: true, InstanceLeaseLimits: secretmodel.DefaultLeaseLimits(), WalletLeaseLimits: secretmodel.DefaultLeaseLimits()}
	f := commandFixture{cfg: cfg, configPath: filepath.Join(root, "config.json"), requestPath: filepath.Join(root, "init.json")}
	private := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{81}, 32))
	defer clear(private)
	c, err := canonicalcbor.New()
	if err != nil {
		t.Fatal(err)
	}
	f.request.Intent = identitymodel.InstanceInitIntent{InstanceInitParameters: identitymodel.InstanceInitParameters{InstanceID: cfg.InstanceID, NodeRole: role, Environment: cfg.Environment}, OperationID: "command-init", OwnerPublicKey: identitymodel.IdentityPublicKey(private[32:])}
	body, err := c.HashInstanceInitIntent(f.request.Intent)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	f.request.Authorization.Message = identitymodel.OwnerCommand{Header: identitymodel.MessageHeader{APIVersion: 1, Domain: identitymodel.DomainOwnerCommand, Environment: cfg.Environment, Resource: identitymodel.MessageResource{Kind: identitymodel.ResourceInstance, InstanceID: cfg.InstanceID}, Algorithm: identitymodel.AlgorithmEd25519, KeyID: identitymodel.IdentityKeyID(f.request.Intent.OwnerPublicKey), CredentialVersion: 1, BodyType: identitymodel.BodyInstanceInit, BodyHash: body}, MessageID: "command-init-proof", Request: identitymodel.RequestBinding{RequestID: string(f.request.Intent.OperationID), IdempotencyKey: identitymodel.InstanceInitIdentityKey}, CommandSequence: 1, IssuedAt: identitymodel.MessageTime(now.UnixMilli()), Expiry: identitymodel.MessageTime(now.Add(10 * time.Minute).UnixMilli())}
	hash, err := c.HashOwnerCommand(f.request.Authorization.Message)
	if err != nil {
		t.Fatal(err)
	}
	f.request.Authorization.Signature = identitymodel.MessageSignature(ed25519.Sign(private, hash[:]))
	f.writeConfig(t)
	f.writeRequest(t)
	return f
}

func (f commandFixture) writeConfig(t *testing.T) {
	t.Helper()
	data, err := json.Marshal(map[string]any{"node_role": f.cfg.NodeRole, "instance_id": f.cfg.InstanceID, "environment": f.cfg.Environment, "data_directory": f.cfg.DataDirectory, "log_level": f.cfg.LogLevel, "development_mode": f.cfg.DevelopmentMode, "minimum_owner_credential_version": f.cfg.MinimumOwnerVersion, "listen_address": f.cfg.ListenAddress})
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(f.configPath, data, 0600); err != nil {
		t.Fatal(err)
	}
}

func (f commandFixture) writeRequest(t *testing.T) {
	t.Helper()
	c, _ := canonicalcbor.New()
	wire, err := c.EncodeSignedOwnerCommand(f.request.Authorization)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(map[string]string{"instance_id": string(f.request.Intent.InstanceID), "operation_id": string(f.request.Intent.OperationID), "node_role": string(f.request.Intent.NodeRole), "environment": f.request.Intent.Environment, "owner_public_key": hex.EncodeToString(f.request.Intent.OwnerPublicKey[:]), "authorization": base64.StdEncoding.EncodeToString(wire)})
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(f.requestPath, data, 0600); err != nil {
		t.Fatal(err)
	}
}

func passwordPipe(t *testing.T, password string) *os.File {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close() })
	if _, err = io.WriteString(w, password); err != nil {
		t.Fatal(err)
	}
	if err = w.Close(); err != nil {
		t.Fatal(err)
	}
	return r
}

func (f commandFixture) init(t *testing.T, password string, want int) commandStatus {
	t.Helper()
	p := passwordPipe(t, password)
	var out, logs bytes.Buffer
	got := RunContext(context.Background(), []string{"init", "--config", f.configPath, "--request", f.requestPath, "--password-fd", strconv.Itoa(int(p.Fd()))}, &out, &logs)
	if got != want {
		t.Fatalf("init exit=%d want=%d, logs=%s", got, want, logs.String())
	}
	if strings.Contains(out.String()+logs.String(), password) {
		t.Fatal("password leaked")
	}
	var status commandStatus
	if want == ExitOK {
		if err := json.Unmarshal(out.Bytes(), &status); err != nil {
			t.Fatal(err)
		}
	} else if out.Len() != 0 {
		t.Fatal("failure returned provisional public identity")
	}
	return status
}

func TestInstanceCommandInitRetryAndWrongPassword(t *testing.T) {
	for _, role := range []domaincore.NodeRole{domaincore.RoleLocal, domaincore.RolePolicy} {
		t.Run(string(role), func(t *testing.T) {
			f := newCommandFixture(t, role)
			first := f.init(t, commandTestPassword, ExitOK)
			if first.State != "SEALED" || first.Ready || first.OwnerVersion != 1 || first.OperationID != f.request.Intent.OperationID {
				t.Fatal("init published incorrect state")
			}
			second := f.init(t, commandTestPassword, ExitOK)
			if first != second {
				t.Fatal("retry regenerated identity")
			}
			f.init(t, "CANARY-wrong-password", ExitFailure)
			if f.init(t, commandTestPassword, ExitOK) != first {
				t.Fatal("wrong password changed identity")
			}
		})
	}
}

type statusWriter struct{ first chan []byte }

func (w statusWriter) Write(data []byte) (int, error) {
	select {
	case w.first <- bytes.Clone(data):
	default:
	}
	return len(data), nil
}

func (f commandFixture) start(t *testing.T, password string, options ...string) (commandStatus, func(), <-chan int) {
	t.Helper()
	args := append([]string{"run", "--config", f.configPath}, options...)
	if password != "" {
		p := passwordPipe(t, password)
		args = append(args, "--password-fd", strconv.Itoa(int(p.Fd())))
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	w := statusWriter{first: make(chan []byte, 1)}
	done := make(chan int, 1)
	go func() { done <- RunContext(ctx, args, w, io.Discard) }()
	var status commandStatus
	select {
	case data := <-w.first:
		if err := json.Unmarshal(data, &status); err != nil {
			t.Fatal(err)
		}
	case code := <-done:
		t.Fatalf("run failed before status: %d", code)
	case <-time.After(20 * time.Second):
		t.Fatal("run startup timed out")
	}
	return status, cancel, done
}

func finishCommand(t *testing.T, cancel func(), done <-chan int) {
	t.Helper()
	cancel()
	select {
	case code := <-done:
		if code != ExitOK {
			t.Fatalf("shutdown failed: %d", code)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("shutdown did not drain")
	}
}

func TestInstanceCommandRunSealedUnlockAndExclusiveLock(t *testing.T) {
	f := newCommandFixture(t, domaincore.RoleLocal)
	f.init(t, commandTestPassword, ExitOK)
	status, cancel, done := f.start(t, "")
	if status.Ready || status.State != "SEALED" {
		t.Fatal("run implicitly unlocked instance")
	}
	var out, logs bytes.Buffer
	if code := RunContext(context.Background(), []string{"run", "--config", f.configPath}, &out, &logs); code != ExitFailure || !strings.Contains(logs.String(), "DATA_DIRECTORY_IN_USE") || out.Len() != 0 {
		t.Fatal("second process accepted live directory")
	}
	finishCommand(t, cancel, done)
	status, cancel, done = f.start(t, commandTestPassword)
	if !status.Ready || status.State != "UNSEALED" {
		t.Fatal("startup password did not validate identity keys")
	}
	finishCommand(t, cancel, done)
	status, cancel, done = f.start(t, "")
	if status.Ready {
		t.Fatal("restart restored a lease")
	}
	finishCommand(t, cancel, done)
}

func TestInstanceCommandRunRejectsUnsafeState(t *testing.T) {
	f := newCommandFixture(t, domaincore.RoleLocal)
	f.init(t, commandTestPassword, ExitOK)
	for _, test := range []struct {
		name     string
		change   func(*startupconfig.Config)
		password string
	}{
		{"role", func(c *startupconfig.Config) { c.NodeRole = domaincore.RolePolicy }, ""},
		{"environment", func(c *startupconfig.Config) { c.Environment = "other" }, ""},
		{"instance", func(c *startupconfig.Config) { c.InstanceID = "other" }, ""},
		{"owner rollback pin", func(c *startupconfig.Config) { c.MinimumOwnerVersion = 2 }, ""},
		{"wrong password", func(*startupconfig.Config) {}, "CANARY-wrong-password"},
	} {
		t.Run(test.name, func(t *testing.T) {
			other := f
			test.change(&other.cfg)
			other.writeConfig(t)
			args := []string{"run", "--config", other.configPath}
			if test.password != "" {
				p := passwordPipe(t, test.password)
				args = append(args, "--password-fd", strconv.Itoa(int(p.Fd())))
			}
			var out, logs bytes.Buffer
			if RunContext(context.Background(), args, &out, &logs) != ExitFailure || out.Len() != 0 || strings.Contains(logs.String(), "CANARY") {
				t.Fatal("unsafe state published readiness or leaked input")
			}
		})
	}
	f.writeConfig(t)
	// A missing persisted identity secret fails even SEALED startup inspection.
	store, err := openCommandStore(context.Background(), f.cfg, true)
	if err != nil {
		t.Fatal(err)
	}
	err = store.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error {
		identity, e := tx.InstanceIdentity().GetIdentity(tx.Context(), f.cfg.InstanceID)
		if e != nil {
			return e
		}
		_, version, e := tx.Secrets().Get(tx.Context(), identity.DeviceSecret())
		if e != nil {
			return e
		}
		return tx.Secrets().Delete(tx.Context(), identity.DeviceSecret(), version)
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = store.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	var out, logs bytes.Buffer
	if RunContext(context.Background(), []string{"run", "--config", f.configPath}, &out, &logs) != ExitFailure || out.Len() != 0 {
		t.Fatal("missing Device secret accepted")
	}
}

func TestInstanceCommandRunNeverCreatesStorage(t *testing.T) {
	f := newCommandFixture(t, domaincore.RoleLocal)
	for _, emptyDirectory := range []bool{false, true} {
		if emptyDirectory {
			if err := os.Mkdir(f.cfg.DataDirectory, 0700); err != nil {
				t.Fatal(err)
			}
		}
		var out, logs bytes.Buffer
		if RunContext(context.Background(), []string{"run", "--config", f.configPath}, &out, &logs) != ExitFailure || out.Len() != 0 {
			t.Fatal("run initialized absent storage")
		}
		if emptyDirectory {
			entries, err := os.ReadDir(f.cfg.DataDirectory)
			if err != nil || len(entries) != 0 {
				t.Fatal("run created a database")
			}
		} else if _, err := os.Stat(f.cfg.DataDirectory); !os.IsNotExist(err) {
			t.Fatal("run created a directory")
		}
	}
	path := filepath.Join(f.cfg.DataDirectory, "walletd.db")
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	var out, logs bytes.Buffer
	if RunContext(context.Background(), []string{"run", "--config", f.configPath}, &out, &logs) != ExitFailure || out.Len() != 0 {
		t.Fatal("run initialized an empty database placeholder")
	}
	stat, err := os.Stat(path)
	if err != nil || stat.Size() != 0 {
		t.Fatal("run migrated an empty database placeholder")
	}
}

func TestBackupCommandInitializesSeparateRole(t *testing.T) {
	f := newCommandFixture(t, domaincore.RoleBackup)
	raw, e := os.ReadFile(f.configPath)
	if e != nil {
		t.Fatal(e)
	}
	var cfg map[string]any
	if json.Unmarshal(raw, &cfg) != nil {
		t.Fatal("config")
	}
	cfg["owner_https_listen_address"] = "127.0.0.1:0"
	cfg["owner_https_certificate_file"] = filepath.Join(filepath.Dir(f.configPath), "s.pem")
	cfg["owner_https_private_key_file"] = filepath.Join(filepath.Dir(f.configPath), "s.key")
	raw, _ = json.Marshal(cfg)
	if e = os.WriteFile(f.configPath, raw, 0600); e != nil {
		t.Fatal(e)
	}
	v := f.init(t, commandTestPassword, ExitOK)
	if v.NodeRole != domaincore.RoleBackup || v.Ready {
		t.Fatal("wrong role/state")
	}
	if f.init(t, commandTestPassword, ExitOK) != v {
		t.Fatal("changed identity on retry")
	}
}

func TestBackupRunServesOnlyBackupRoutes(t *testing.T) {
	f := newCommandFixture(t, domaincore.RoleBackup)
	dir := filepath.Dir(f.configPath)
	seed := httptest.NewTLSServer(http.NotFoundHandler())
	cert := seed.TLS.Certificates[0]
	seed.Close()
	certPath, keyPath := filepath.Join(dir, "tls-cert.pem"), filepath.Join(dir, "tls-key.pem")
	if e := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}), 0600); e != nil {
		t.Fatal(e)
	}
	der, e := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0600); e != nil {
		t.Fatal(e)
	}
	clear(der)
	ln, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	addr := ln.Addr().String()
	ln.Close()
	raw, _ := os.ReadFile(f.configPath)
	var cfg map[string]any
	json.Unmarshal(raw, &cfg)
	cfg["owner_https_listen_address"] = addr
	cfg["owner_https_certificate_file"] = certPath
	cfg["owner_https_private_key_file"] = keyPath
	raw, _ = json.Marshal(cfg)
	if e = os.WriteFile(f.configPath, raw, 0600); e != nil {
		t.Fatal(e)
	}
	f.init(t, commandTestPassword, ExitOK)
	roots := x509.NewCertPool()
	leaf, e := x509.ParseCertificate(cert.Certificate[0])
	if e != nil {
		t.Fatal(e)
	}
	roots.AddCert(leaf)
	client := http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}}, Timeout: 5 * time.Second}
	for range 2 {
		proc, reader := commandChild(t, f, "run")
		var status commandStatus
		if json.Unmarshal(childLine(t, reader), &status) != nil || status.NodeRole != domaincore.RoleBackup || !status.Ready {
			t.Fatal("backup did not start")
		}
		for path, want := range map[string]int{"/v1/backup/register": 403, "/v1/transactions:prepare": 404} {
			resp, e := client.Post("https://"+addr+path, "application/json", strings.NewReader("{}"))
			if e != nil {
				t.Fatal(e)
			}
			resp.Body.Close()
			if resp.StatusCode != want {
				t.Fatal(path, resp.StatusCode)
			}
		}
		proc.Process.Signal(os.Interrupt)
		if e = proc.Wait(); e != nil {
			t.Fatal(e)
		}
	}
}

func TestAuthorityDisasterStartupRemainsBlockedAfterOwnerUnlock(t *testing.T) {
	for _, role := range []domaincore.NodeRole{domaincore.RoleLocal, domaincore.RolePolicy} {
		t.Run(string(role), func(t *testing.T) {
			f := newCommandFixture(t, role)
			f.init(t, commandTestPassword, ExitOK)
			want := domaincore.ErrLocalStateRecoveryBlocked
			if role == domaincore.RolePolicy {
				want = domaincore.ErrPolicyStateRecoveryBlocked
			}
			normal, cancel, done := f.start(t, "")
			if normal.AuthorityState != "" {
				t.Fatal("clean restart blocked", normal)
			}
			finishCommand(t, cancel, done)
			for _, args := range [][]string{{"--authority-state", "old-snapshot"}, nil} {
				status, cancel, done := f.start(t, commandTestPassword, args...)
				if !status.Ready || status.AuthorityState != want.Error() {
					t.Fatal("identity unlock bypassed block", status)
				}
				finishCommand(t, cancel, done)
			}
		})
	}
}

func TestShutdownCheckpointFailureStillClosesKeys(t *testing.T) {
	f := newCommandFixture(t, domaincore.RoleLocal)
	f.init(t, commandTestPassword, ExitOK)
	ctx := context.Background()
	store, err := openCommandStore(ctx, f.cfg, true)
	if err != nil {
		t.Fatal(err)
	}
	n, err := loadCommandNode(ctx, ctx, f.cfg, store)
	if err != nil {
		t.Fatal(err)
	}
	// Force the final checkpoint to fail after the node has been assembled.
	if err = store.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if err = n.close(); err == nil {
		t.Fatal("lost checkpoint failure")
	}
	if _, err = n.keys.InstanceLocker().Status(ctx, f.cfg.InstanceID); !errors.Is(err, domaincore.ErrKeyRuntimeClosed) {
		t.Fatal("runtime still accessible", err)
	}
}

func TestInstancePasswordMaintenanceAndReceipt(t *testing.T) {
	f := newCommandFixture(t, domaincore.RoleLocal)
	first := f.init(t, commandTestPassword, ExitOK)
	const next = "CANARY-next-instance-password"
	run := func(command string, want int, args ...string) string {
		t.Helper()
		var out, logs bytes.Buffer
		code := Run(append([]string{command, "--config", f.configPath, "--operation", "change-I1"}, args...), &out, &logs)
		if code != want {
			t.Fatalf("exit %d logs %s", code, logs.String())
		}
		for _, pw := range []string{next, commandTestPassword} {
			if strings.Contains(out.String()+logs.String(), pw) {
				t.Fatal("printed password")
			}
		}
		return out.String()
	}
	change := func(old string, want int) {
		t.Helper()
		run("change-instance-password", want, "--old-password-fd", strconv.Itoa(int(passwordPipe(t, old).Fd())), "--new-password-fd", strconv.Itoa(int(passwordPipe(t, next).Fd())))
	}
	locked, e := openCommandStore(context.Background(), f.cfg, true)
	if e != nil {
		t.Fatal(e)
	}
	change(commandTestPassword, ExitFailure)
	if e = locked.Close(context.Background()); e != nil {
		t.Fatal(e)
	}
	change("CANARY-incorrect", ExitFailure)
	run("instance-password-status", ExitFailure)
	change(commandTestPassword, ExitOK)
	receipt := run("instance-password-status", ExitOK)
	if !strings.Contains(receipt, `"applied_version":2`) {
		t.Fatal(receipt)
	}
	var cleanOut, cleanLog bytes.Buffer
	if Run([]string{"clean-storage", "--config", f.configPath}, &cleanOut, &cleanLog) != ExitOK {
		t.Fatal(cleanLog.String())
	}
	if !strings.Contains(run("instance-password-status", ExitOK), `"cleanup":"COMPLETE"`) {
		t.Fatal("lost cleanup result")
	}
	f.init(t, commandTestPassword, ExitFailure)
	if got := f.init(t, next, ExitOK); got.DeviceKeyID != first.DeviceKeyID || got.AuditKeyID != first.AuditKeyID {
		t.Fatal("identity changed")
	}
}
