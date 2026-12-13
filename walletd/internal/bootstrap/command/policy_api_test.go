//go:build linux || darwin

package command

import (
	"context"
	"encoding/json"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
)

func TestCommandPolicyAdminOnlyAndRestart(t *testing.T) {
	f := newCommandFixture(t, core.RolePolicy)
	f.init(t, commandTestPassword, ExitOK)
	root, e := os.MkdirTemp("/tmp", "aw-policy-command-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(root)
	root, e = filepath.EvalSymlinks(root)
	if e != nil {
		t.Fatal(e)
	}
	f.cfg.ListenAddress = filepath.Join(root, "run", "admin.sock")
	if e = validateCommandConfig(f.cfg); e != nil {
		t.Fatal(e)
	}
	f.writeConfig(t)
	for _, pwd := range []string{commandTestPassword, ""} {
		status, cancel, done := f.start(t, pwd)
		if status.NodeRole != core.RolePolicy || status.Ready != (pwd != "") {
			t.Fatal("wrong Policy readiness")
		}
		tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", f.cfg.ListenAddress)
		}}
		client := &http.Client{Transport: tr}
		response, e := client.Get("http://unix/v1/status")
		if e != nil {
			t.Fatal(e)
		}
		var v map[string]any
		e = json.NewDecoder(response.Body).Decode(&v)
		response.Body.Close()
		tr.CloseIdleConnections()
		finishCommand(t, cancel, done)
		if e != nil || v["node_role"] != "policy" || v["identity_ready"] != (pwd != "") {
			t.Fatal("wrong API status", e)
		}
		if _, e = os.Lstat(f.cfg.ListenAddress); !os.IsNotExist(e) {
			t.Fatal("socket not cleaned")
		}
	}
}
