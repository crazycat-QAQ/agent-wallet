//go:build linux || darwin

package keyruntime

import (
	"bufio"
	"context"
	"fmt"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/localfs"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/sqlite"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestInitProcessHelper(t *testing.T) {
	phase := os.Getenv("WALLETD_INIT_TEST_PHASE")
	if phase == "" {
		return
	}
	path := os.Getenv("WALLETD_INIT_TEST_PATH")
	store, err := sqlite.Open(context.Background(), sqlite.Options{Directory: localfs.Options{Path: path, DevelopmentMode: true}})
	expect(t, err, nil)
	svc, _ := fastInitializer(t, store)
	pause := func() { fmt.Println("READY"); select {} }
	if phase == "claim" {
		svc.entropy = entropyFunc(func([]byte) (int, error) { pause(); return 0, nil })
	} else if phase == "key" {
		count := 0
		svc.store = uowFunc(func(c context.Context, fn func(storageports.TxPorts) error) error {
			count++
			err := store.WithinTransaction(c, fn)
			if err == nil && count == 2 {
				pause()
			}
			return err
		})
	} else {
		t.Fatal("unknown helper phase")
	}
	_, err = svc.Prepare(context.Background(), initRequest(t))
	t.Fatalf("helper returned unexpectedly: %v", err)
}

func TestInitializationProcessKillResumesSameOperation(t *testing.T) {
	for _, phase := range []string{"claim", "key"} {
		t.Run(phase, func(t *testing.T) {
			root, err := filepath.EvalSymlinks(t.TempDir())
			expect(t, err, nil)
			path := filepath.Join(root, "instance")
			cmd := exec.Command(os.Args[0], "-test.run=^TestInitProcessHelper$")
			// Only public fixture routing goes into the environment; credentials
			// are test-local values, never command-line or environment inputs.
			cmd.Env = append(os.Environ(), "WALLETD_INIT_TEST_PHASE="+phase, "WALLETD_INIT_TEST_PATH="+path)
			stdout, err := cmd.StdoutPipe()
			expect(t, err, nil)
			expect(t, cmd.Start(), nil)
			waited := false
			t.Cleanup(func() {
				if !waited {
					_ = cmd.Process.Kill()
					_ = cmd.Wait()
				}
			})
			ready := make(chan string, 1)
			go func() { line, _ := bufio.NewReader(stdout).ReadString('\n'); ready <- line }()
			select {
			case line := <-ready:
				if line != "READY\n" {
					t.Fatalf("helper not ready: %q", line)
				}
			case <-time.After(15 * time.Second):
				t.Fatal("helper timeout")
			}
			expect(t, cmd.Process.Kill(), nil)
			_ = cmd.Wait()
			waited = true
			store, err := sqlite.Open(context.Background(), sqlite.Options{Directory: localfs.Options{Path: path, DevelopmentMode: true}})
			expect(t, err, nil)
			defer store.Close(context.Background())
			svc, _ := fastInitializer(t, store)
			progress, err := svc.Inspect(context.Background(), testInstance)
			expect(t, err, nil)
			if progress.OperationID != "init-1" || progress.InstanceState != domaincore.InstanceUninitialized || progress.KeyPrepared != (phase == "key") {
				t.Fatal("crash checkpoint mismatch")
			}
			if phase == "key" {
				svc.entropy = entropyFunc(func([]byte) (int, error) { t.Fatal("regenerated persisted IDK after process death"); return 0, nil })
			}
			result, err := svc.Prepare(context.Background(), initRequest(t))
			expect(t, err, nil)
			if result.OperationID != "init-1" || !result.KeyPrepared || result.OperationState != domaincore.OperationRunning {
				t.Fatal("crash resume did not preserve identity")
			}
			expect(t, store.IntegrityCheck(context.Background()), nil)
		})
	}
}
