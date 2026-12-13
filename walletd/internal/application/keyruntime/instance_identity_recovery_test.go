//go:build linux || darwin

package keyruntime

import (
	"bufio"
	"context"
	"fmt"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/entropy"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/localfs"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/sqlite"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestIdentityInitProcessHelper(t *testing.T) {
	phase := os.Getenv("WALLETD_IDENTITY_TEST_PHASE")
	if phase == "" {
		return
	}
	store, err := sqlite.Open(context.Background(), sqlite.Options{Directory: localfs.Options{Path: os.Getenv("WALLETD_IDENTITY_TEST_PATH"), DevelopmentMode: true}})
	expect(t, err, nil)
	pause := func() { fmt.Println("READY"); select {} }
	uow := uowFunc(func(ctx context.Context, fn func(storageports.TxPorts) error) error {
		mark := ""
		err := store.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
			if err := fn(identityMarkTx{tx, &mark}); err != nil {
				return err
			}
			if phase == "before-commit" && mark == "identity" {
				pause()
			}
			return nil
		})
		if err == nil && (phase == "binding" && mark == "binding" || phase == "after-commit" && mark == "identity") {
			pause()
		}
		return err
	})
	s := identityInitializer(t, uow, true)
	_, err = s.Initialize(context.Background(), identityInitRequest(t, s))
	t.Fatalf("helper returned: %v", err)
}

func TestIdentityInitializationProcessKillRecovery(t *testing.T) {
	for _, phase := range []string{"binding", "before-commit", "after-commit"} {
		t.Run(phase, func(t *testing.T) {
			root, err := filepath.EvalSymlinks(t.TempDir())
			expect(t, err, nil)
			path := filepath.Join(root, "instance")
			cmd := exec.Command(os.Args[0], "-test.run=^TestIdentityInitProcessHelper$")
			cmd.Env = append(os.Environ(), "WALLETD_IDENTITY_TEST_PHASE="+phase, "WALLETD_IDENTITY_TEST_PATH="+path)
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
			s := identityInitializer(t, store, true)
			req := identityInitRequest(t, s)
			before, err := s.read(context.Background(), testInstance)
			expect(t, err, nil)
			if before.binding.Intent != req.Intent || before.progress.operation.Ref.OperationID != req.Intent.OperationID {
				t.Fatal("lost original intent")
			}
			if (before.progress.parent.State == domaincore.InstanceInitialized) != (phase == "after-commit") {
				t.Fatal("partial crash commit")
			}
			if phase == "after-commit" {
				s.entropy = entropyFunc(func([]byte) (int, error) { t.Fatal("regenerated durable identity"); return 0, nil })
			}
			got, err := s.Initialize(context.Background(), req)
			expect(t, err, nil)
			if phase == "after-commit" && got.Identity != before.identity {
				t.Fatal("recovery replaced identity")
			}
			expect(t, store.IntegrityCheck(context.Background()), nil)
		})
	}
}

func TestIdentityInitializationCompetingCommitCannotReplaceWinner(t *testing.T) {
	store, _ := emptyInitStore(t)
	first := identityInitializer(t, store, true)
	req := identityInitRequest(t, first)
	var winner identitymodel.InstanceIdentityInitResult
	entered := false
	first.entropy = entropyFunc(func(b []byte) (int, error) {
		if !entered {
			entered = true
			other := identityInitializer(t, store, true)
			var err error
			winner, err = other.Initialize(context.Background(), req)
			expect(t, err, nil)
		}
		return (entropy.System{}).Read(b)
	})
	got, err := first.Initialize(context.Background(), req)
	expect(t, err, domaincore.ErrVersionConflict)
	expectIdentityFailure(t, got, err)
	replay := identityInitializer(t, store, true)
	result, err := replay.Initialize(context.Background(), req)
	expect(t, err, nil)
	if result != winner {
		t.Fatal("losing candidate replaced winner")
	}
}

func TestIdentityInitializationProofRenewalPreservesReceipt(t *testing.T) {
	store, _ := emptyInitStore(t)
	s := identityInitializer(t, store, true)
	req := identityInitRequest(t, s)
	result, err := s.Initialize(context.Background(), req)
	expect(t, err, nil)
	now := s.now().Add(time.Hour)
	s.now = func() time.Time { return now }
	got, err := s.Initialize(context.Background(), req)
	expectIdentityFailure(t, got, err)
	signInit(t, s, &req, 51)
	got, err = s.Initialize(context.Background(), req)
	expect(t, err, nil)
	if got != result {
		t.Fatal("renewed proof reset receipt or command chain genesis")
	}
	wrong := req
	wrong.Intent.OperationID = "new-operation"
	signInit(t, s, &wrong, 51)
	got, err = s.Initialize(context.Background(), wrong)
	expect(t, err, domaincore.ErrIdempotencyConflict)
	expectIdentityFailure(t, got, err)
}
