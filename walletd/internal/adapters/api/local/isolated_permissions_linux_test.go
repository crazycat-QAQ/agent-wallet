package local

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/localfs"
)

// Explicit opt-in, in a disposable root-run Linux container/VM. The test only
// changes permissions under its own temporary directory and creates no accounts.
func TestDedicatedUserIsolation(t *testing.T) {
	if os.Getenv("WALLETD_ISOLATION_TEST") != "1" {
		t.Skip("isolated Linux fixture")
	}
	const daemon, agent, shared = 31001, 31002, 31003
	root := os.Getenv("WALLETD_ISOLATION_ROOT")
	program := filepath.Join(root, "walletd-test")
	unit := filepath.Join(root, "walletd.service")
	run := filepath.Join(root, "run")
	socket := filepath.Join(run, "agent.sock")
	switch os.Getenv("WALLETD_ISOLATION_CHILD") {
	case "daemon":
		if os.Geteuid() != daemon {
			t.Fatal("wrong daemon uid")
		}
		ctx := context.Background()
		if err := localfs.CheckInstallation(ctx, []string{unit}); err != nil {
			t.Fatal(err)
		}
		if _, err := localfs.ReadStartupFile(ctx, filepath.Join(root, "config"), 64); err != nil {
			t.Fatal(err)
		}
		uid, gid := uint32(agent), uint32(shared)
		s, err := Start(ctx, Options{SocketPath: socket, AIUID: &uid, GroupID: &gid}, func(context.Context) (bool, error) { return true, nil })
		if err != nil {
			t.Fatal(err)
		}
		defer closeServer(t, s)
		ready := os.NewFile(3, "ready")
		if _, err = ready.Write([]byte{1}); err != nil {
			t.Fatal(err)
		}
		ready.Close()
		_, err = io.Copy(io.Discard, os.Stdin)
		if err != nil {
			t.Fatal(err)
		}
		return
	case "agent":
		if os.Geteuid() != agent {
			t.Fatal("wrong agent uid")
		}
		for _, p := range []string{program, unit, filepath.Join(root, "config"), filepath.Join(root, "owner.pub"), filepath.Join(root, "private", "walletd.db")} {
			f, err := os.OpenFile(p, os.O_WRONLY, 0)
			if err == nil {
				f.Close()
				t.Fatalf("writable %s", p)
			}
			if !errors.Is(err, os.ErrPermission) {
				t.Fatal(err)
			}
		}
		for _, name := range []string{"walletd.db", "walletd.db-wal", "secret"} {
			if _, err := os.ReadFile(filepath.Join(root, "private", name)); !errors.Is(err, os.ErrPermission) {
				t.Fatal("private read", name, err)
			}
		}
		resp, err := unixClient(t, socket).Get("http://unix/live")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Fatal(resp.Status)
		}
		if resp, err := unixClient(t, filepath.Join(run, "admin.sock")).Get("http://unix/ready"); err == nil {
			resp.Body.Close()
			t.Fatal("admin connection accepted")
		}
		if err := os.Rename(program, program+".moved"); !errors.Is(err, os.ErrPermission) {
			t.Fatal("replace executable", err)
		}
		return
	}
	if os.Geteuid() != 0 {
		t.Fatal("run inside an isolated root-owned test environment")
	}
	root, err := os.MkdirTemp("/tmp", "walletd-uid-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(root)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.Chmod(root, 0755))
	program = filepath.Join(root, "walletd-test")
	self, err := os.Executable()
	must(err)
	src, err := os.Open(self)
	must(err)
	defer src.Close()
	dst, err := os.OpenFile(program, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0755)
	must(err)
	_, err = io.Copy(dst, src)
	must(err)
	must(dst.Close())
	for _, name := range []string{"walletd.service", "config", "owner.pub"} {
		must(os.WriteFile(filepath.Join(root, name), []byte("fixture"), 0644))
	}
	private := filepath.Join(root, "private")
	must(os.Mkdir(private, 0700))
	must(os.Chown(private, daemon, shared))
	for _, name := range []string{"walletd.db", "walletd.db-wal", "secret"} {
		p := filepath.Join(private, name)
		must(os.WriteFile(p, []byte("fixture"), 0600))
		must(os.Chown(p, daemon, shared))
	}
	run = filepath.Join(root, "run")
	must(os.Mkdir(run, 0710))
	must(os.Chown(run, daemon, shared))
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	child := func(role string, uid uint32) *exec.Cmd {
		cmd := exec.CommandContext(ctx, program, "-test.run=^TestDedicatedUserIsolation$")
		cmd.Env = append(os.Environ(), "WALLETD_ISOLATION_CHILD="+role, "WALLETD_ISOLATION_ROOT="+root)
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: shared}}
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		return cmd
	}
	server := child("daemon", daemon)
	ready, signal, err := os.Pipe()
	must(err)
	defer ready.Close()
	server.ExtraFiles = []*os.File{signal}
	stop, err := server.StdinPipe()
	must(err)
	must(server.Start())
	signal.Close()
	defer func() {
		stop.Close()
		if err := server.Wait(); err != nil {
			t.Error(err)
		}
	}()
	var marker [1]byte
	_, err = io.ReadFull(ready, marker[:])
	must(err)
	must(child("agent", agent).Run())
}
