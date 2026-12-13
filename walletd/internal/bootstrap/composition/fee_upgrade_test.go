//go:build linux || darwin

package composition

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/localfs"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/sqlite"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/bootstrap/config"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

// Complete W1 in a separate process, then reopen A's and B's original
// databases and verify that replay cannot change the plan or charge twice.
func TestW1CompletedRequestAfterRestart(t *testing.T) {
	root, err := os.MkdirTemp("/tmp", "aw6a-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	root, err = filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestMPCPolicyFinalitySuccess$", "-test.count=1")
	cmd.Env = append(os.Environ(), "AW_CH9_CRASH_HELPER=1", "AW_CH9_CRASH_ROOT="+root)
	if raw, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("settlement subprocess: %v %s", err, raw)
	}
	open := func(id string) *sqlite.Store {
		store, err := sqlite.Open(ctx, sqlite.Options{Directory: localfs.Options{Path: filepath.Join(root, id, "data"), ExistingOnly: true, DevelopmentMode: true}})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { store.Close(context.Background()) })
		return store
	}
	// Cleanup follows store/key shutdown.
	b := open("sign-policy")
	var original quota.Entry
	err = b.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		snap, e := tx.Quota().Snapshot(c, quota.Scope{Environment: "test", Wallet: core.WalletRef{InstanceID: "sign-policy", WalletID: "W1"}})
		if e != nil {
			return e
		}
		if len(snap.Entries) != 1 {
			return core.ErrScopeMismatch
		}
		original = snap.Entries[0]
		final, e := tx.Quota().MPCResolution(c, original.Ref)
		if e != nil {
			return e
		}
		if original.EVM.FeeContract != "" || original.State != quota.Settled || original.Slot.Nonce != 9 || original.EVM.NativeValue != apiAmount(t, "50000000000000000") || final.Final == nil || final.Final.ActualGas != apiAmount(t, "42000") || final.FeeContract != "" || final.Final.FeeContract != "" {
			return core.ErrScopeMismatch
		}
		return tx.Quota().Verify(c, original.Ref)
	})
	if err != nil {
		t.Fatal(err)
	}
	a := open("sign-local")
	ref := original.Ref
	ref.Wallet.InstanceID = "sign-local"
	err = a.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		plan, hash, e := storage.LocalSignPlan(tx.Context(), tx, ref)
		if e != nil {
			return e
		}
		cp, e := tx.MPCSessions().Commitment(tx.Context(), ref.Wallet, ref.RequestID)
		if e != nil {
			return e
		}
		if hash != original.Plan.Hash || cp.PlanHash != hash || plan.Parameters().FeeContract != "" || cp.RequestID != ref.RequestID {
			return core.ErrScopeMismatch
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{NodeRole: core.RolePolicy, InstanceID: "sign-policy", Environment: "test", MinimumOwnerVersion: 1, DevelopmentMode: true, DataDirectory: filepath.Join(root, "sign-policy", "data"), InstanceLeaseLimits: secret.DefaultLeaseLimits(), WalletLeaseLimits: secret.DefaultLeaseLimits()}
	keys, err := NewKeyRuntime(b, cfg.InstanceID, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer keys.Close(context.Background())
	node, err := NewPolicyNode(ctx, b, keys, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer node.Close()
	before := readPolicySignLedger(t, b, original.Ref)
	for range 2 {
		if err = node.management.TaskParticipant().ReconcilePolicyQuota(ctx, original.Ref, nil); err != nil {
			t.Fatal(err)
		}
	}
	if readPolicySignLedger(t, b, original.Ref) != before || original.EVM.FeeContract.Rule() != evm.ExecutionFees {
		t.Fatal("authorization reinterpreted or charged again after restart")
	}
}
