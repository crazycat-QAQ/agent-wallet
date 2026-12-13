//go:build linux || darwin

package composition

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	mc "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/management"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestW1MPCRecoveryInventory(t *testing.T) {
	f, q := protectedTask(t)
	a, b := nodesFor(f)
	ctx := storage.PeerAdmission(context.Background())
	if e := creationEndpoint(t, f, a, b, nil).Run(ctx, q.ID); e != nil {
		t.Fatal(e)
	}
	for _, h := range []*pairingHTTP{f.a, f.b} {
		ref := core.WalletRef{WalletID: q.Wallet.WalletID, InstanceID: h.f.cfg.InstanceID}
		var cmd m.Body
		e := h.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
			mat, e := tx.MPCConfigs().Active(tx.Context(), ref)
			if e != nil {
				return e
			}
			w, e := tx.Wallets().Get(tx.Context(), ref)
			cmd = m.Body{Environment: h.f.cfg.Environment, Wallet: ref.WalletID, Instance: ref.InstanceID, ExpectedVersion: w.Version, ConfigID: mat.Config, PackageHash: mat.Backup, InputID: "recovery-test-input-00000000000000001"}
			return e
		})
		if e != nil {
			t.Fatal(e)
		}
		unlockActiveTestWallet(t, h, q, cmd.ConfigID, "recovery-unlock")
		post := func(verb string, raw []byte, proof identity.SignedOwnerCommand, key []byte) (int, []byte) {
			deadline := time.Now().Add(3 * time.Second)
			for {
				code, out := h.call(t, h.client, "POST", "/v1/admin/wallets/"+string(ref.WalletID)+":"+verb, raw, proof, "", key)
				var result struct {
					Error struct {
						Code string `json:"code"`
					} `json:"error"`
				}
				if code != 409 || json.Unmarshal(out, &result) != nil || result.Error.Code != "TRANSACTION_IN_USE" || !time.Now().Before(deadline) {
					return code, out
				}
				time.Sleep(25 * time.Millisecond)
			}
		}
		call := func(action string, verb, op, want string, key []byte) {
			t.Helper()
			b := cmd
			b.Action = m.MPCVerify
			if action == "candidate" {
				b.Action = m.MPCCandidateStatus
				b.Creation = "mpc-restore"
				b.InputID = ""
			}
			if action == "health" {
				b.Action = m.MPCHealth
				b.InputID = ""
			}
			b.Operation = core.OperationID(op)
			c, _ := mc.NewManagementCodec()
			raw, e := c.EncodeManagement(b)
			if e != nil {
				t.Fatal(e)
			}
			hash, _ := c.HashManagement(b)
			proof := pairingProofIssued(t, h.s, h.f, b.Action, op, hash, time.Now().Add(-time.Second), b.Resource())
			code, out := post(verb, raw, proof, key)
			var result m.Result
			if code != 200 || json.Unmarshal(out, &result) != nil || result.State != want {
				t.Fatalf("%s %s %d %s", verb, want, code, out)
			}
		}
		// Both inventory and the initial verification are already committed by CREATE1.
		call("health", "mpc-backup-health", "initial-health", "HEALTHY", nil)
		for _, v := range []struct {
			act  identity.APIAction
			path string
		}{{m.MPCRestore, "mpc-restore"}, {m.MPCBackup, "mpc-backup"}} {
			cmd.Action = v.act
			cmd.Operation = core.OperationID(v.path)
			codec, _ := mc.NewManagementCodec()
			raw, e := codec.EncodeManagement(cmd)
			if e != nil {
				t.Fatal(e)
			}
			hash, _ := codec.HashManagement(cmd)
			proof := pairingProofIssued(t, h.s, h.f, cmd.Action, string(cmd.Operation), hash, time.Now().Add(-time.Second), cmd.Resource())
			for range 2 {
				code, out := post(v.path, raw, proof, testRecovery(h))
				if code != 200 {
					t.Fatalf("%s %s %d %s", h.f.cfg.NodeRole, v.path, code, out)
				}
			}
		}
		call("candidate", "mpc-restore-status", "read-candidate", "CANDIDATE_STAGED", nil)
		call("verify", "mpc-verify-backup", "verify-good", "VERIFIED", testRecovery(h))
		call("health", "mpc-backup-health", "ok-health", "HEALTHY", nil)
		call("verify", "mpc-verify-backup", "verify-bad", "VERIFY_FAILED", bytes.Repeat([]byte{222}, 32))
		call("health", "mpc-backup-health", "failed-health", "VERIFY_FAILED", nil)
		call("verify", "mpc-verify-backup", "verify-again", "VERIFIED", testRecovery(h))
		if e := os.Remove(filepath.Join(h.f.cfg.DataDirectory+".recovery-packages", hex.EncodeToString(cmd.PackageHash[:]))); e != nil {
			t.Fatal(e)
		}
		call("health", "mpc-backup-health", "missing-health", "MISSING", nil)

	}
}
