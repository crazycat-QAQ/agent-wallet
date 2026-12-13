//go:build linux || darwin

package command

import (
	"context"
	"encoding/json"
	"errors"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestCommandLocalUnixAPISealedAndRestart(t *testing.T) {
	f := newCommandFixture(t, core.RoleLocal)
	f.init(t, commandTestPassword, ExitOK)
	root, e := os.MkdirTemp("/tmp", "aw-command-")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { os.RemoveAll(root) })
	root, e = filepath.EvalSymlinks(root)
	if e != nil {
		t.Fatal(e)
	}
	f.cfg.ListenAddress = filepath.Join(root, "run", "agent.sock")
	f.writeConfig(t)
	for i := 0; i < 2; i++ {
		_, cancel, done := f.start(t, "")
		tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", f.cfg.ListenAddress)
		}}
		client := &http.Client{Transport: tr, Timeout: time.Second}
		response, e := client.Get("http://unix/v1/status")
		if e != nil {
			t.Fatal(e)
		}
		var v map[string]any
		e = json.NewDecoder(response.Body).Decode(&v)
		response.Body.Close()
		tr.CloseIdleConnections()
		if e != nil || response.StatusCode != 200 || v["state"] != "SEALED" || v["identity_ready"] != false || len(v) != 5 {
			t.Fatal("startup API exposes private or false readiness", e, v)
		}
		finishCommand(t, cancel, done)
		if _, e = os.Lstat(f.cfg.ListenAddress); !errors.Is(e, os.ErrNotExist) {
			t.Fatal("shutdown left socket")
		}
	}
}

func TestCommandRejectsNonlocalAndPrivateDirectoryListeners(t *testing.T) {
	f := newCommandFixture(t, core.RoleLocal)
	for _, p := range []string{"127.0.0.1:9999", filepath.Join(f.cfg.DataDirectory, "agent.sock"), filepath.Join(f.cfg.DataDirectory, "nested", "agent.sock")} {
		cfg := f.cfg
		cfg.ListenAddress = p
		if validateCommandConfig(cfg) == nil {
			t.Fatal("unsafe listener config accepted")
		}
	}
	cfg := f.cfg
	cfg.NodeRole = core.RolePolicy
	cfg.ListenAddress = "/tmp/policy-api/agent.sock"
	if validateCommandConfig(cfg) == nil {
		t.Fatal("policy installed local API")
	}
}

func TestCommandUnixSocketProcessSignalAndCrashRecovery(t *testing.T) {
	for _, crash := range []bool{false, true} {
		t.Run(map[bool]string{false: "sigterm", true: "kill"}[crash], func(t *testing.T) {
			f := newCommandFixture(t, core.RoleLocal)
			f.init(t, commandTestPassword, ExitOK)
			root, e := os.MkdirTemp("/tmp", "aw-process-")
			if e != nil {
				t.Fatal(e)
			}
			t.Cleanup(func() { os.RemoveAll(root) })
			root, e = filepath.EvalSymlinks(root)
			if e != nil {
				t.Fatal(e)
			}
			f.cfg.ListenAddress = filepath.Join(root, "run", "agent.sock")
			f.writeConfig(t)
			child, reader := commandChild(t, f, "run")
			var status commandStatus
			if e = json.Unmarshal(childLine(t, reader), &status); e != nil || !status.Ready {
				t.Fatal("child not ready", e)
			}
			if crash {
				e = child.Process.Kill()
			} else {
				e = child.Process.Signal(syscall.SIGTERM)
			}
			if e != nil {
				t.Fatal(e)
			}
			done := make(chan error, 1)
			go func() { done <- child.Wait() }()
			select {
			case e = <-done:
				if !crash && e != nil {
					t.Fatal(e)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("child did not stop")
			}
			status, cancel, run := f.start(t, "")
			if status.Ready {
				t.Fatal("restart restored old lease")
			}
			finishCommand(t, cancel, run)
		})
	}
}

func TestCommandObserverRetriesBusinessTransactionContention(t *testing.T) {
	f := newCommandFixture(t, core.RoleLocal)
	f.init(t, commandTestPassword, ExitOK)
	s, e := openCommandStore(context.Background(), f.cfg, true)
	if e != nil {
		t.Fatal(e)
	}
	n, e := loadCommandNode(context.Background(), context.Background(), f.cfg, s)
	if e != nil {
		s.Close(context.Background())
		t.Fatal(e)
	}
	defer n.close()
	before, e := inspectCommandNode(context.Background(), n, f.cfg)
	if e != nil {
		t.Fatal(e)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error { close(entered); <-release; return nil })
	}()
	<-entered
	got, e := refreshCommandNode(context.Background(), n, f.cfg, before)
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if e != nil || got != before {
		t.Fatal("ordinary API transaction stopped identity observer", e)
	}
	bad := f.cfg
	bad.Environment = "other"
	if _, e = refreshCommandNode(context.Background(), n, bad, before); e == nil {
		t.Fatal("real identity mismatch ignored")
	}
}
