//go:build linux || darwin

package local

import (
	"context"
	"encoding/json"
	"errors"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func socketTestPath(t *testing.T) string {
	t.Helper()
	root, e := os.MkdirTemp("/tmp", "aw-api-")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	root, e = filepath.EvalSymlinks(root)
	if e != nil {
		t.Fatal(e)
	}
	return filepath.Join(root, "run", "agent.sock")
}
func closeServer(t *testing.T, s *Server) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if e := s.Close(ctx); e != nil {
		t.Fatal(e)
	}
}
func unixClient(t *testing.T, path string) *http.Client {
	t.Helper()
	tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", path)
	}}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, Timeout: 2 * time.Second}
}

func TestUnixServerMinimalStatusPermissionsAndRestart(t *testing.T) {
	path := socketTestPath(t)
	s, e := Start(context.Background(), Options{SocketPath: path, DevelopmentMode: true}, func(context.Context) (bool, error) { return false, nil })
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	for name, mode := range map[string]os.FileMode{filepath.Dir(path): 0700, path: 0660, filepath.Join(filepath.Dir(path), "admin.sock"): 0600} {
		st, e := os.Stat(name)
		if e != nil || st.Mode().Perm() != mode {
			t.Fatal("wrong permissions", e)
		}
	}
	for _, p := range []string{path, filepath.Join(filepath.Dir(path), "admin.sock")} {
		response, e := unixClient(t, p).Get("http://unix/v1/status")
		if e != nil {
			t.Fatal(e)
		}
		var v map[string]any
		e = json.NewDecoder(response.Body).Decode(&v)
		response.Body.Close()
		if e != nil || response.StatusCode != 200 || len(v) != 5 || v["identity_ready"] != false || v["development_mode"] != true || v["state"] != "SEALED" {
			t.Fatal("private or false status", v, e)
		}
	}
	if _, e = Start(context.Background(), Options{SocketPath: path, DevelopmentMode: true}, func(context.Context) (bool, error) { return true, nil }); e == nil {
		t.Fatal("live socket directory stolen")
	}
	closeServer(t, s)
	if _, e = os.Lstat(path); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("owned socket left behind")
	}
	s, e = Start(context.Background(), Options{SocketPath: path, DevelopmentMode: true}, func(context.Context) (bool, error) { return false, nil })
	if e != nil {
		t.Fatal("restart failed", e)
	}
	closeServer(t, s)
}

func TestUnixServerRejectsForeignNodesAndRecoversStaleSockets(t *testing.T) {
	for _, mode := range []string{"file", "symlink", "stale", "live"} {
		t.Run(mode, func(t *testing.T) {
			path := socketTestPath(t)
			if e := os.Mkdir(filepath.Dir(path), 0700); e != nil {
				t.Fatal(e)
			}
			switch mode {
			case "file":
				if e := os.WriteFile(path, []byte("preserve"), 0600); e != nil {
					t.Fatal(e)
				}
			case "symlink":
				if e := os.Symlink("other", path); e != nil {
					t.Fatal(e)
				}
			default:
				l, e := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
				if e != nil {
					t.Fatal(e)
				}
				l.SetUnlinkOnClose(false)
				if e = os.Chmod(path, 0660); e != nil {
					t.Fatal(e)
				}
				if mode == "stale" {
					l.Close()
				} else {
					defer l.Close()
				}
			}
			s, e := Start(context.Background(), Options{SocketPath: path, DevelopmentMode: true}, func(context.Context) (bool, error) { return false, nil })
			if mode == "stale" {
				if e != nil {
					t.Fatal("stale socket not recovered", e)
				}
				closeServer(t, s)
			} else {
				if e == nil {
					closeServer(t, s)
					t.Fatal("foreign node removed")
				}
				if _, e = os.Lstat(path); e != nil {
					t.Fatal("foreign node deleted")
				}
			}
		})
	}
}

func TestUnixServerCleanupPreservesReplacementFile(t *testing.T) {
	path := socketTestPath(t)
	s, e := Start(context.Background(), Options{SocketPath: path, DevelopmentMode: true}, func(context.Context) (bool, error) { return false, nil })
	if e != nil {
		t.Fatal(e)
	}
	if e = os.Rename(path, path+".old"); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(path, []byte("preserve"), 0600); e != nil {
		t.Fatal(e)
	}
	if e = s.Close(context.Background()); e == nil {
		t.Fatal("replacement not detected")
	}
	raw, e := os.ReadFile(path)
	if e != nil || string(raw) != "preserve" {
		t.Fatal("unowned replacement deleted")
	}
}

func TestUnixServerUIDPolicyAndProductionValidation(t *testing.T) {
	ai := uint32(2002)
	if !allowedUID(1001, 1001, &ai, true) || !allowedUID(ai, 1001, &ai, false) || allowedUID(ai, 1001, &ai, true) || allowedUID(3003, 1001, &ai, false) {
		t.Fatal("UID boundary failed")
	}
	for _, p := range []string{"relative.sock", "127.0.0.1:8080", "/tmp/../agent.sock", "/tmp/admin.sock"} {
		if e := validateOptions(Options{SocketPath: p, DevelopmentMode: true, RequestTimeout: time.Second, MaxConnections: 1}); e == nil {
			t.Fatal("unsafe path accepted")
		}
	}
	if e := validateOptions(Options{SocketPath: "/tmp/agent.sock", RequestTimeout: time.Second, MaxConnections: 1}); !errors.Is(e, core.ErrIsolationRequired) {
		t.Fatal("production missing isolation accepted")
	}
}

func TestLocalHTTPTimeoutPanicAndUnavailableRoutes(t *testing.T) {
	for _, mode := range []string{"timeout", "panic", "admin", "query", "method"} {
		t.Run(mode, func(t *testing.T) {
			h := newHandler(func(ctx context.Context) (bool, error) {
				if mode == "timeout" {
					<-ctx.Done()
					return false, ctx.Err()
				}
				if mode == "panic" {
					panic("CANARY-private-panic")
				}
				return false, nil
			}, 50*time.Millisecond, true)
			path, method := "http://unix/v1/status", "GET"
			want := 500
			switch mode {
			case "timeout":
				want = 504
			case "admin":
				path = "http://unix/v1/admin/wallets:create"
				want = 404
			case "query":
				path += "?secret=CANARY-query"
				want = 400
			case "method":
				method = "POST"
				want = 405
			}
			r := httptest.NewRequest(method, path, nil)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != want || strings.Contains(w.Body.String(), "CANARY") {
				t.Fatal("unsafe transport result", w.Code, w.Body.String())
			}
		})
	}
}

func TestUnixServerShutdownCancelsAndDrainsRequests(t *testing.T) {
	path := socketTestPath(t)
	entered := make(chan struct{})
	drained := make(chan struct{})
	s, e := Start(context.Background(), Options{SocketPath: path, DevelopmentMode: true}, func(ctx context.Context) (bool, error) {
		close(entered)
		<-ctx.Done()
		close(drained)
		return false, ctx.Err()
	})
	if e != nil {
		t.Fatal(e)
	}
	done := make(chan struct{})
	client := unixClient(t, path)
	go func() {
		defer close(done)
		r, e := client.Get("http://unix/v1/status")
		if e == nil {
			io.Copy(io.Discard, r.Body)
			r.Body.Close()
		}
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("request not started")
	}
	closeServer(t, s)
	select {
	case <-drained:
	default:
		t.Fatal("handler not drained before close")
	}
	<-done
}

func TestUnixServerConnectionBoundAndFormalModes(t *testing.T) {
	path := socketTestPath(t)
	entered, release := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	s, e := Start(context.Background(), Options{SocketPath: path, DevelopmentMode: true, MaxConnections: 1}, func(ctx context.Context) (bool, error) {
		if calls.Add(1) == 1 {
			close(entered)
			select {
			case <-release:
			case <-ctx.Done():
				return false, ctx.Err()
			}
		}
		return false, nil
	})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	first := unixClient(t, path)
	first.Transport.(*http.Transport).DisableKeepAlives = true
	done := make(chan error, 1)
	go func() {
		r, e := first.Get("http://unix/v1/status")
		if e == nil {
			r.Body.Close()
		}
		done <- e
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("first request did not enter")
	}
	second := unixClient(t, path)
	r, e := second.Get("http://unix/v1/status")
	if e == nil {
		r.Body.Close()
		t.Fatal("connection cap bypassed")
	}
	if calls.Load() != 1 {
		t.Fatal("excess request reached application")
	}
	close(release)
	if e = <-done; e != nil {
		t.Fatal(e)
	}
	closeServer(t, s)
	if os.Geteuid() == 0 || os.Getegid() == 0 {
		return
	}
	path = socketTestPath(t)
	ai, gid := uint32(os.Geteuid()+1), uint32(os.Getegid())
	s, e = Start(context.Background(), Options{SocketPath: path, AIUID: &ai, GroupID: &gid}, func(context.Context) (bool, error) { return false, nil })
	if e != nil {
		t.Fatal("formal socket assembly failed", e)
	}
	defer closeServer(t, s)
	st, e := os.Stat(filepath.Dir(path))
	if e != nil || st.Mode().Perm() != 0710 {
		t.Fatal("formal directory access expanded", e)
	}
}

func TestUnixServerRejectsSymlinkDirectoryAndOversizedHeaders(t *testing.T) {
	path := socketTestPath(t)
	if e := os.Mkdir(filepath.Dir(path)+"-real", 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink(filepath.Dir(path)+"-real", filepath.Dir(path)); e != nil {
		t.Fatal(e)
	}
	if s, e := Start(context.Background(), Options{SocketPath: path, DevelopmentMode: true}, func(context.Context) (bool, error) { return false, nil }); e == nil {
		closeServer(t, s)
		t.Fatal("directory link followed")
	}
	path = socketTestPath(t)
	s, e := Start(context.Background(), Options{SocketPath: path, DevelopmentMode: true}, func(context.Context) (bool, error) { return false, nil })
	if e != nil {
		t.Fatal(e)
	}
	defer closeServer(t, s)
	c, e := net.DialTimeout("unix", path, time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	_, e = io.WriteString(c, "GET /v1/status HTTP/1.1\r\nHost: unix\r\nX-Test: "+strings.Repeat("x", 32<<10)+"\r\n\r\n")
	// The server may reject the header and close before the oversized write
	// finishes; still inspect its bounded parser response.
	raw, e := io.ReadAll(c)
	if !strings.Contains(string(raw), "431") {
		t.Fatal("unbounded request headers", e)
	}
}

func TestUnixServerDrainTimeoutRetainsSocketOwnership(t *testing.T) {
	path := socketTestPath(t)
	entered, release := make(chan struct{}), make(chan struct{})
	s, e := Start(context.Background(), Options{SocketPath: path, DevelopmentMode: true}, func(context.Context) (bool, error) { close(entered); <-release; return false, nil })
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	done := make(chan struct{})
	client := unixClient(t, path)
	go func() {
		defer close(done)
		r, e := client.Get("http://unix/v1/status")
		if e == nil {
			r.Body.Close()
		}
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		close(release)
		t.Fatal("request did not enter")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if e = s.Close(ctx); !errors.Is(e, context.DeadlineExceeded) {
		close(release)
		t.Fatal("active request was not drained", e)
	}
	_, e = Start(context.Background(), Options{SocketPath: path, DevelopmentMode: true}, func(context.Context) (bool, error) { return false, nil })
	if e == nil {
		close(release)
		t.Fatal("timed-out shutdown released directory lock")
	}
	close(release)
	<-done
	closeServer(t, s)
}
