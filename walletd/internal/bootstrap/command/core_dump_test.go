//go:build linux || darwin

package command

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestWalletdCrashWithResidentCanaryDisablesCoreDump(t *testing.T) {
	const child = "AW_CH10_CORE_FIXTURE"
	if os.Getenv(child) == "1" {
		var limit unix.Rlimit
		if e := unix.Getrlimit(unix.RLIMIT_CORE, &limit); e != nil {
			t.Fatal(e)
		}
		if limit.Max > 0 {
			limit.Cur = min(limit.Max, 4096)
			if e := unix.Setrlimit(unix.RLIMIT_CORE, &limit); e != nil {
				t.Fatal(e)
			}
		}
		// Invoke the real run entry point. The deliberately absent config stops
		// startup after installing the process guard, before any store opens.
		dir, e := os.Getwd()
		if e != nil {
			t.Fatal(e)
		}
		if code := Run([]string{"run", "--config", filepath.Join(dir, "absent-config")}, io.Discard, io.Discard); code != ExitFailure {
			t.Fatal("unexpected lifecycle result", code)
		}
		if e := unix.Getrlimit(unix.RLIMIT_CORE, &limit); e != nil || limit.Cur != 0 || limit.Max != 0 {
			t.Fatal("walletd permits core dumps")
		}
		payload := make([]byte, 64)
		if _, e := io.ReadFull(os.Stdin, payload); e != nil {
			t.Fatal(e)
		}
		fmt.Fprintln(os.Stdout, "core guard active")
		debug.SetTraceback("crash")
		if e := unix.Kill(os.Getpid(), unix.SIGABRT); e != nil {
			t.Fatal(e)
		}
		time.Sleep(time.Second)
		runtime.KeepAlive(payload)
		t.Fatal("expected fatal signal")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	var nonce [32]byte
	if _, e := rand.Read(nonce[:]); e != nil {
		t.Fatal(e)
	}
	canary := []byte(hex.EncodeToString(nonce[:]))
	dir := t.TempDir()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestWalletdCrashWithResidentCanaryDisablesCoreDump$")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), child+"=1")
	cmd.Stdin = bytes.NewReader(canary)
	output, e := cmd.CombinedOutput()
	var exited *exec.ExitError
	if !errors.As(e, &exited) || !bytes.Contains(output, []byte("core guard active")) {
		t.Fatal("child did not reach protected crash", e)
	}
	status := exited.Sys().(syscall.WaitStatus)
	if !status.Signaled() || status.Signal() != syscall.SIGABRT || bytes.Contains(output, canary) {
		t.Fatal("unexpected crash status or diagnostic leak", status)
	}
	entries, e := os.ReadDir(dir)
	if e != nil || len(entries) != 0 {
		t.Fatal("unexpected crash artifacts", e, len(entries))
	}
}
