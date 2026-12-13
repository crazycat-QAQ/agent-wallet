//go:build linux || darwin

package composition

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/localfs"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/sqlite"
	config "github.com/crazycat-QAQ/agent-wallet/walletd/internal/bootstrap/config"
	chain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/management"
	quota "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	variant "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/replacement"
	secret "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestChapter8ProcessHelper(t *testing.T) {
	if os.Getenv("AW_CH8_CRASH_HELPER") != "1" {
		return
	}
	agentTransactionHTTP(t, true, os.Getenv("AW_CH8_CRASH_MODE"))
}
func TestChapter8SIGKILLRecoveryNeverResigns(t *testing.T) {
	for _, mode := range []string{"variant-gate-kill", "variant-save-kill"} {
		t.Run(mode, func(t *testing.T) {
			root, e := filepath.EvalSymlinks(t.TempDir())
			if e != nil {
				t.Fatal(e)
			}
			ready := filepath.Join(root, "ready.json")
			command := exec.Command(os.Args[0], "-test.run=^TestChapter8ProcessHelper$", "-test.timeout=90s")
			command.Env = append(os.Environ(), "AW_CH8_CRASH_HELPER=1", "AW_CH8_CRASH_ROOT="+root, "AW_CH8_CRASH_READY="+ready, "AW_CH8_CRASH_MODE="+mode)
			var output bytes.Buffer
			command.Stdout = &output
			command.Stderr = &output
			if e = command.Start(); e != nil {
				t.Fatal(e)
			}
			killed := false
			defer func() {
				if !killed {
					_ = command.Process.Kill()
					_ = command.Wait()
				}
			}()
			deadline := time.Now().Add(60 * time.Second)
			var ref job.JobRef
			for {
				data, e := os.ReadFile(ready)
				if e == nil {
					if e = json.Unmarshal(data, &ref); e != nil {
						t.Fatal(e)
					}
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("child did not reach durable boundary", output.String())
				}
				time.Sleep(20 * time.Millisecond)
			}
			if e = command.Process.Kill(); e != nil {
				t.Fatal(e)
			}
			e = command.Wait()
			killed = true
			if e == nil {
				t.Fatal("child was not killed")
			}
			s, e := sqlite.Open(context.Background(), sqlite.Options{Directory: localfs.Options{Path: filepath.Join(root, "data"), DevelopmentMode: true}})
			if e != nil {
				t.Fatal(e)
			}
			defer s.Close(context.Background())
			cfg := config.Config{NodeRole: core.RoleLocal, InstanceID: "local-node", Environment: "test", MinimumOwnerVersion: 1, InstanceLeaseLimits: secret.DefaultLeaseLimits(), WalletLeaseLimits: secret.DefaultLeaseLimits()}
			selection := chain.Selection{Chain: chain.Ref{Namespace: evm.Namespace, Reference: "1"}, Profile: evm.Descriptor().Ref}
			cfg.EVMRPCProfiles = []evm.RPCSettings{{Selection: selection, Endpoint: "http://127.0.0.1:1", AllowLoopbackHTTP: true, RequestTimeout: time.Second, QueryTimeout: 2 * time.Second, MaxResponseBytes: 1 << 20, MaxScanBlocks: 4, MaxBlockTransactions: 32, Finality: evm.FinalityConfirmations, Confirmations: 2}}
			gas, _ := evm.NewGasLimit(21000)
			fee := evm.EIP1559FeeBounds{MaxGasLimit: gas, MaxFeePerGas: apiAmount(t, "20"), MaxPriorityFeePerGas: apiAmount(t, "2")}
			cfg.EVMPreparation = &config.EVMPreparation{Fees: evm.PrepareFeeSchedule{Native: fee, ERC20: fee, Contract: fee}, MaxOutstanding: 8}
			keys, e := NewKeyRuntime(s, cfg.InstanceID, cfg)
			if e != nil {
				t.Fatal(e)
			}
			defer keys.Close(context.Background())
			node, e := NewLocalNode(context.Background(), s, keys, cfg)
			if e != nil {
				t.Fatal(e)
			}
			defer node.Close()
			codec, _ := canonical.NewManagementCodec()
			id, _ := canonical.New()
			owner := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{43}, 32))
			defer clear(owner)
			f := &managementFixture{n: node, s: s, cfg: &keyRuntimeFixtureConfig{cfg: cfg, keys: keys}, c: codec, id: id, owner: owner, password: managementTestSecret(t, "CANARY-management-wallet-password")}
			var r variant.Record
			var exposure variant.Certificate
			var view model.WalletView
			if e = s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
				var e error
				r, e = tx.Replacements().Get(tx.Context(), ref)
				if e != nil {
					return e
				}
				if r.State != variant.Exposed {
					t.Fatal("committed variant Gate lost")
				}
				entry, e := tx.Quota().Get(tx.Context(), ref)
				if e != nil {
					return e
				}
				if entry.State != quota.Exposed {
					t.Fatal("killed risk released")
				}
				exposure, e = tx.Replacements().Certificate(tx.Context(), ref, "EXPOSURE")
				if e != nil {
					return e
				}
				wallet, e := tx.Wallets().Get(tx.Context(), ref.Wallet)
				view = model.WalletView{WalletID: ref.Wallet.WalletID, Version: wallet.Version}
				return e
			}); e != nil {
				t.Fatal(e)
			}
			b := f.body(identity.ActionInstanceUnseal, "kill-recovery-unseal", nil)
			b.InputID = "crash-recovery-input-000000000001"
			if _, e = node.management.Unseal(context.Background(), f.request(t, b), model.Input{Password: managementTestSecret(t, "CANARY-local-node-password")}); e != nil {
				t.Fatal(e)
			}
			b = f.body(identity.ActionWalletUnlock, "kill-recovery-unlock", &view)
			b.InputID = "crash-recovery-input-000000000002"
			if _, e = node.management.Unlock(context.Background(), f.request(t, b), model.Input{Password: f.password}); e != nil {
				t.Fatal(e)
			}
			confirmation := evm.ConfirmBody{Ref: r.Ref, Plan: r.Plan, NonceGeneration: r.Slot.Generation, JobVersion: 2, ValidUntil: r.ValidUntil}
			out, _, e := node.management.Confirm(context.Background(), evm.ConfirmRequest{Body: confirmation, Proof: *r.Confirmation.Agent})
			if mode == "variant-gate-kill" {
				if !errors.Is(e, core.ErrSigningUncertain) || out.Variant == nil || out.Variant.State != "SIGNATURE_UNKNOWN" {
					t.Fatal("killed attempt re-executed", e)
				}
			} else {
				if e != nil || out.Variant == nil || out.Variant.State != "SIGNED" {
					t.Fatal("stored ciphertext not recovered", e)
				}
				pc, _ := canonical.NewPayloadReadCodec()
				body := evm.PayloadReadBody{Ref: ref, OperationID: "kill-recovery-payload", PlanHash: r.PlanHash}
				hash, _ := pc.HashPayloadRead(body)
				delivered := false
				e = node.management.WithSignedPayload(context.Background(), body, f.agentProof(t, identity.ActionTransactionSignedPayload, string(body.OperationID), ref.Wallet, hash), func(_ context.Context, hash string, raw secret.SecretBytes) error {
					delivered = true
					if len(hash) != 66 || raw.Len() < 100 {
						t.Fatal("bad recovered artifact")
					}
					return nil
				})
				if e != nil || !delivered {
					t.Fatal("recovered payload unavailable", e)
				}
			}
			if e = s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
				after, e := tx.Replacements().Certificate(tx.Context(), ref, "EXPOSURE")
				if e != nil {
					return e
				}
				if after.Body.AttemptID != exposure.Body.AttemptID || after.Body.Sequence != exposure.Body.Sequence {
					t.Fatal("recovery created a new Gate")
				}
				return nil
			}); e != nil {
				t.Fatal(e)
			}
		})
	}
}
