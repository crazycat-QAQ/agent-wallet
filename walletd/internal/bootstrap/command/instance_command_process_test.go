//go:build linux || darwin

package command

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/localfs"
	composition "github.com/crazycat-QAQ/agent-wallet/walletd/internal/bootstrap/composition"
	startupconfig "github.com/crazycat-QAQ/agent-wallet/walletd/internal/bootstrap/config"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

func TestInstanceCommandProcessHelper(t *testing.T) {
	mode := os.Getenv("WALLETD_COMMAND_TEST_MODE")
	if mode == "" {
		t.Skip("subprocess only")
	}
	config := os.Getenv("WALLETD_COMMAND_TEST_CONFIG")
	request := os.Getenv("WALLETD_COMMAND_TEST_REQUEST")
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if mode == "run" {
		code := RunContext(ctx, []string{"run", "--config", config, "--password-fd", "3"}, os.Stdout, os.Stderr)
		stop()
		os.Exit(code)
	}
	// Stop at the existing durable key-preparation boundary. Killing here
	// simulates interruption of the same init workflow before identity commit.
	data, err := localfs.ReadStartupFile(ctx, config, startupconfig.MaxConfigBytes)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := startupconfig.DecodeConfig(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	data, err = localfs.ReadStartupFile(ctx, request, startupconfig.MaxConfigBytes)
	if err != nil {
		t.Fatal(err)
	}
	req, err := decodeInitDocument(data)
	if err != nil {
		t.Fatal(err)
	}
	password, err := readPasswordFD(ctx, 3)
	if err != nil {
		t.Fatal(err)
	}
	store, err := openCommandStore(ctx, cfg, false)
	if err != nil {
		t.Fatal(err)
	}
	prepare, err := composition.NewInstanceInitializer(store)
	if err != nil {
		t.Fatal(err)
	}
	_, err = prepare.Prepare(ctx, identitymodel.InstanceInitRequest{InstanceInitParameters: req.Intent.InstanceInitParameters, OperationID: req.Intent.OperationID, Password: password})
	password.Destroy()
	if err != nil {
		t.Fatal(err)
	}
	fingerprint, err := commandWrapperFingerprint(ctx, store, cfg.InstanceID)
	if err != nil {
		t.Fatal(err)
	}
	if err = json.NewEncoder(os.Stdout).Encode(fingerprint); err != nil {
		t.Fatal(err)
	}
	<-ctx.Done()
	if err = store.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func commandWrapperFingerprint(ctx context.Context, store storageports.UnitOfWork, id domaincore.InstanceID) (hash [32]byte, err error) {
	err = store.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
		envelope, _, e := tx.InstanceKeys().Get(tx.Context(), id)
		if e == nil {
			hash = sha256.Sum256(envelope.WrappedIDK.Ciphertext)
		}
		return e
	})
	return hash, err
}

func commandChild(t *testing.T, f commandFixture, mode string) (*exec.Cmd, *bufio.Reader) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run=^TestInstanceCommandProcessHelper$")
	if binary := os.Getenv("WALLETD_LIFECYCLE_TEST_BINARY"); binary != "" && mode == "run" {
		cmd = exec.Command(binary, "run", "--config", f.configPath, "--password-fd", "3")
	}
	cmd.Env = append(os.Environ(), "WALLETD_COMMAND_TEST_MODE="+mode, "WALLETD_COMMAND_TEST_CONFIG="+f.configPath, "WALLETD_COMMAND_TEST_REQUEST="+f.requestPath)
	cmd.ExtraFiles = []*os.File{passwordPipe(t, commandTestPassword)}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = io.Discard
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill() })
	return cmd, bufio.NewReader(stdout)
}

func childLine(t *testing.T, r *bufio.Reader) []byte {
	t.Helper()
	done := make(chan []byte, 1)
	go func() { data, _ := r.ReadBytes('\n'); done <- data }()
	select {
	case data := <-done:
		if len(data) == 0 {
			t.Fatal("child failed before checkpoint")
		}
		return data
	case <-time.After(20 * time.Second):
		t.Fatal("child checkpoint timed out")
	}
	return nil
}

func TestInstanceCommandKillAndResumeOriginalInit(t *testing.T) {
	f := newCommandFixture(t, domaincore.RoleLocal)
	cmd, reader := commandChild(t, f, "stage")
	var before [32]byte
	if err := json.Unmarshal(childLine(t, reader), &before); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err == nil {
		t.Fatal("expected killed init process")
	}
	status := f.init(t, commandTestPassword, ExitOK)
	if status.OperationID != f.request.Intent.OperationID {
		t.Fatal("resumed a new operation")
	}
	store, err := openCommandStore(context.Background(), f.cfg, true)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close(context.Background())
	after, err := commandWrapperFingerprint(context.Background(), store, f.cfg.InstanceID)
	if err != nil || before != after {
		t.Fatal("recovery regenerated or rewrapped IDK")
	}
}

func TestInstanceCommandSIGTERMReleasesProcessLock(t *testing.T) {
	f := newCommandFixture(t, domaincore.RolePolicy)
	f.init(t, commandTestPassword, ExitOK)
	cmd, reader := commandChild(t, f, "run")
	var status commandStatus
	if err := json.Unmarshal(childLine(t, reader), &status); err != nil {
		t.Fatal(err)
	}
	if !status.Ready {
		t.Fatal("child did not unseal")
	}
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("SIGTERM shutdown timed out")
	}
	store, err := openCommandStore(context.Background(), f.cfg, true)
	if err != nil {
		t.Fatal("process lock was not released", err)
	}
	if err = store.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestInstanceCommandOutputFailureReleasesStorage(t *testing.T) {
	f := newCommandFixture(t, domaincore.RoleLocal)
	p := passwordPipe(t, commandTestPassword)
	var logs bytes.Buffer
	code := RunContext(context.Background(), []string{"init", "--config", f.configPath, "--request", f.requestPath, "--password-fd", strconv.Itoa(int(p.Fd()))}, failingWriter{}, &logs)
	if code != ExitFailure {
		t.Fatal("output failure reported success")
	}
	f.init(t, commandTestPassword, ExitOK)
}
