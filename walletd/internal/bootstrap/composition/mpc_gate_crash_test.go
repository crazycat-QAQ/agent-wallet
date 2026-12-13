//go:build linux || darwin

package composition

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/localfs"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/sqlite"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/bootstrap/config"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/audit"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/outbox"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/mpc"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func isPolicyCrashChild() bool {
	return os.Getenv("AW_CH12_KILL") != "" && os.Getenv("AW_CH9_CRASH_HELPER") == "1"
}
func writePolicyCrashRef(t *testing.T, ref job.JobRef) {
	t.Helper()
	raw, e := json.Marshal(ref)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(os.Getenv("AW_CH9_CRASH_ROOT"), "request"), raw, 0600); e != nil {
		t.Fatal(e)
	}
}

// A byte on fd 3 tells the parent that the requested boundary was actually
// reached. For the COMMIT race the writer continues; either durable outcome is legal.
func policyCrashPoint(where string) {
	if !isPolicyCrashChild() || os.Getenv("AW_CH12_KILL") != where {
		return
	}
	f := os.NewFile(3, "crash-ready")
	if _, e := f.Write([]byte{1}); e != nil {
		panic(e)
	}
	f.Close()
	if where != "commit-racing" {
		select {}
	}
}

// The Policy participant uses the production CMP protocol and authenticated IO.
type crashSignWire struct{ mpc.MessageIO }

func (w crashSignWire) Receive(ctx context.Context) (m.Envelope, error) {
	env, err := w.MessageIO.Receive(ctx)
	if err == nil && env.Header.Round == 4 {
		policyCrashPoint("before-gate")
	}
	return env, err
}

func (w crashSignWire) Send(ctx context.Context, round m.Round, payload []byte) error {
	err := w.MessageIO.Send(ctx, round, payload)
	if err == nil && round.Number == 5 && round.Broadcast {
		policyCrashPoint("share-written")
	}
	return err
}

type crashGateOutbox struct{ storage.OutboxRepository }

func (o crashGateOutbox) Enqueue(ctx context.Context, chain audit.Chain, id string, destinations []outbox.Destination, at time.Time) error {
	isGate := chain.Actor == core.RolePolicy && strings.HasPrefix(id, "quota-gate-")
	if isGate {
		policyCrashPoint("audit-written")
	}
	err := o.OutboxRepository.Enqueue(ctx, chain, id, destinations, at)
	if err == nil && isGate {
		policyCrashPoint("outbox-written")
	}
	return err
}

func TestMPCPolicyCrashChild(t *testing.T) {
	if !isPolicyCrashChild() {
		t.Skip("subprocess fixture")
	}
	mode := ""
	if os.Getenv("AW_CH12_KILL") == "reserve-committed" {
		mode = "base-policy-exact"
	}
	runMPCSign(t, true, mode)
	t.Fatal("subprocess survived requested crash")
}
func TestMPCPolicySIGKILL(t *testing.T) {
	for _, stage := range []string{"reserve-committed", "before-gate", "audit-written", "outbox-written", "journal-written", "ledger-written", "commit-racing", "commit-returned", "share-written"} {
		t.Run(stage, func(t *testing.T) {
			root, e := os.MkdirTemp("/tmp", "aw12-")
			if e != nil {
				t.Fatal(e)
			}
			defer os.RemoveAll(root)
			root, e = filepath.EvalSymlinks(root)
			if e != nil {
				t.Fatal(e)
			}
			ready, signal, e := os.Pipe()
			if e != nil {
				t.Fatal(e)
			}
			defer ready.Close()
			defer signal.Close()
			deadline, cancel := context.WithTimeout(context.Background(), 150*time.Second)
			defer cancel()
			cmd := exec.CommandContext(deadline, os.Args[0], "-test.run=^TestMPCPolicyCrashChild$", "-test.timeout=145s")
			cmd.Env = append(os.Environ(), "AW_CH9_CRASH_HELPER=1", "AW_CH9_CRASH_ROOT="+root, "AW_CH12_KILL="+stage)
			cmd.ExtraFiles = []*os.File{signal}
			var log bytes.Buffer
			cmd.Stdout = &log
			cmd.Stderr = &log
			if e = cmd.Start(); e != nil {
				t.Fatal(e)
			}
			signal.Close()
			var marker [1]byte
			_, readErr := io.ReadFull(ready, marker[:])
			killErr := cmd.Process.Kill()
			e = cmd.Wait()
			var stopped *exec.ExitError
			if readErr != nil || marker[0] != 1 || killErr != nil || !errors.As(e, &stopped) || stopped.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
				t.Fatalf("boundary %s: %v %v %v %s", stage, readErr, killErr, e, log.String())
			}
			b, e := os.ReadFile(filepath.Join(root, "request"))
			if e != nil {
				t.Fatal(e)
			}
			var ref job.JobRef
			if json.Unmarshal(b, &ref) != nil || ref.Validate() != nil {
				t.Fatal("invalid restart request")
			}
			c := storage.PeerAdmission(context.Background())
			dir := filepath.Join(root, string(ref.Wallet.InstanceID), "data")
			store, e := sqlite.Open(c, sqlite.Options{Directory: localfs.Options{Path: dir, DevelopmentMode: true}})
			if e != nil {
				t.Fatal(e)
			}
			defer store.Close(c)
			if e := store.WithinTransaction(c, func(tx storage.TxPorts) error {
				entry, e := tx.Quota().Get(tx.Context(), ref)
				if e != nil {
					return e
				}
				query, e := tx.Quota().MPCPlan(tx.Context(), ref)
				if e != nil {
					return e
				}
				if stage == "reserve-committed" {
					if entry.EVM.FeeContract != evm.AdditiveEstimateV1 || query.Plan.Parameters().FeeContract != entry.EVM.FeeContract || entry.EVM.MaximumGasCost != apiAmount(t, "30000000000000") || entry.State != quota.Reserved {
						return core.ErrScopeMismatch
					}
				} else if entry.EVM.FeeContract != "" || query.Plan.Parameters().FeeContract != "" || query.Plan.Parameters().FeeContract.Rule() != evm.ExecutionFees {
					return core.ErrScopeMismatch
				}
				return tx.Quota().Verify(tx.Context(), ref)
			}); e != nil {
				t.Fatal("persisted R9 authorization", e)
			}
			before := readPolicySignLedger(t, store, ref)
			if before.Nonce != 9 || before.Principal != apiAmount(t, "50000000000000000") || before.Entries != 1 {
				t.Fatal("unexpected W1 exposure", before)
			}
			if before.Gate != before.GateAudit || before.Gate != before.GateJournal || before.Gate != before.GateOutbox || (before.State == quota.Exposed) != before.Gate {
				t.Fatalf("partial Gate %+v", before)
			}
			if stage != "commit-racing" && before.Gate != (stage == "commit-returned" || stage == "share-written") {
				t.Fatalf("incorrect commit outcome %+v", before)
			}
			// Run the same startup interruption and unlock path as walletd, then process
			// the surviving request twice. A missing RPC can never refund an exposure.
			if e = store.WithinTransaction(c, func(tx storage.TxPorts) error {
				return tx.MPCSessions().Interrupt(tx.Context(), identity.MessageTime(time.Now().UnixMilli()))
			}); e != nil {
				t.Fatal(e)
			}
			cfg := config.Config{NodeRole: core.RolePolicy, InstanceID: ref.Wallet.InstanceID, Environment: ref.Environment, MinimumOwnerVersion: 1, DataDirectory: dir, DevelopmentMode: true, InstanceLeaseLimits: secret.DefaultLeaseLimits(), WalletLeaseLimits: secret.DefaultLeaseLimits()}
			keys, e := NewKeyRuntime(store, cfg.InstanceID, cfg)
			if e != nil {
				t.Fatal(e)
			}
			t.Cleanup(func() { keys.Close(c) })
			node := startPairingHTTP(t, store, &keyRuntimeFixtureConfig{cfg: cfg, keys: keys})
			node.unsealOperation(t, "policy-crash-reopen")
			participant := node.policyNode.management.TaskParticipant()
			// A pre-reply reservation has no opened session or terminal fence;
			// after a committed gate the payment may already be signed.
			keepOriginal := stage == "reserve-committed" || before.Gate
			for range 2 {
				e = participant.ReconcilePolicyQuota(c, ref, nil)
				if keepOriginal && !errors.Is(e, core.ErrAuthorizationUnavailable) || !keepOriginal && e != nil {
					t.Fatal("reconcile", e)
				}
			}
			after := readPolicySignLedger(t, store, ref)
			if keepOriginal && after != before || !keepOriginal && (after.State != quota.Released || after.JournalSeq != before.JournalSeq+1 || after.AuditSeq != before.AuditSeq+1) {
				t.Fatalf("restart changed ledger twice: %+v -> %+v", before, after)
			}
			t.Logf("nonce=%d gate=%t before=%s after=%s entries=%d audit=%d->%d journal=%d->%d",
				before.Nonce, before.Gate, before.State, after.State, after.Entries,
				before.AuditSeq, after.AuditSeq, before.JournalSeq, after.JournalSeq)
		})
	}
}
