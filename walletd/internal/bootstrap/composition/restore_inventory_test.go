//go:build linux || darwin

package composition

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/localfs"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/sqlite"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/management"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestOwnerRestoreCandidateInventory(t *testing.T) {
	f := newManagementFixture(t)
	phrase := managementTestSecret(t, "TREZOR")
	ready, pkg := f.ready(t, f.stagePhrase(t, "hd-restore", &phrase))
	b := f.body(model.Restore, "candidate-1", ready.Wallet)
	b.PackageHash = pkg.Hash()
	b.InputID = "restore-input-01234567890123456789"
	q := f.request(t, b)
	ctx := context.Background()
	input := model.Input{Password: f.password, RecoveryKey: f.recovery}
	for range 2 {
		r, e := f.n.management.Restore(ctx, q, input)
		if e != nil || r.State != "CANDIDATE_STAGED" {
			t.Fatal(r.State, e)
		}
	}
	if e := f.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		v, e := tx.Recovery().HD(tx.Context(), b.WalletRef(), b.Operation)
		if e != nil {
			return e
		}
		if !v.Root.HasPassphrase || v.PackageHash != b.PackageHash || v.Root.Root != *ready.Wallet.Root {
			t.Fatal("wrong candidate")
		}
		w, e := tx.Wallets().Get(tx.Context(), b.WalletRef())
		if e != nil || w.Version != b.ExpectedVersion {
			t.Fatal("active wallet changed")
		}
		return nil
	}); e != nil {
		t.Fatal(e)
	}
}

func TestHDBackupReadbackAfterRestart(t *testing.T) {
	f := newManagementFixture(t)
	ctx := context.Background()
	phrase := managementTestSecret(t, "TREZOR")
	ready, pkg := f.ready(t, f.stagePhrase(t, "reopen-source", &phrase))
	cmd := f.body(model.Restore, "stored-candidate", ready.Wallet)
	cmd.PackageHash = pkg.Hash()
	cmd.InputID = "restore-input-01234567890123456789"
	_, e := f.n.management.Restore(ctx, f.request(t, cmd), model.Input{Password: f.password, RecoveryKey: f.recovery})
	if e != nil {
		t.Fatal(e)
	}
	f.n.Close()
	if e = f.cfg.keys.Close(ctx); e != nil {
		t.Fatal(e)
	}
	if e = f.s.Close(ctx); e != nil {
		t.Fatal(e)
	}
	db, e := sqlite.Open(ctx, sqlite.Options{Directory: localfs.Options{Path: f.cfg.cfg.DataDirectory, DevelopmentMode: true, ExistingOnly: true}})
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close(ctx)
	keys, e := NewKeyRuntime(db, f.cfg.cfg.InstanceID, f.cfg.cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer keys.Close(ctx)
	f.s = db
	h, e := recoveryAdmin(http.NotFoundHandler(), db, keys, f.cfg.cfg, f.c, f.id, f.n.walletReady)
	if e != nil {
		t.Fatal(e)
	}
	call := func(b model.Body, path string, key []byte, want string, imported ...[]byte) {
		t.Helper()
		r := f.request(t, b)
		body, _ := f.c.EncodeManagement(b)
		proof, _ := f.id.EncodeSignedOwnerCommand(r.Proof)
		payload := map[string][]byte{"body": body, "proof": proof}
		if len(imported) == 1 {
			payload["package"] = imported[0]
		}
		if key != nil {
			payload["recovery_key"] = key
		}
		wire, _ := json.Marshal(payload)
		defer clear(wire)
		req := httptest.NewRequest("POST", "/v1/admin/wallets/"+string(b.Wallet)+":"+path, bytes.NewReader(wire))
		req.Header.Set("Content-Type", "application/json")
		rw := httptest.NewRecorder()
		h.ServeHTTP(rw, req)
		var out model.Result
		if rw.Code != 200 || json.Unmarshal(rw.Body.Bytes(), &out) != nil || out.State != want {
			t.Fatal(path, rw.Code, rw.Body.String())
		}
	}
	b := cmd
	b.Operation = "read-reopened"
	b.Action = model.CandidateStatus
	b.Creation = cmd.Operation
	b.InputID = ""
	call(b, "restore-status", nil, "CANDIDATE_STAGED")
	b.Creation = ""
	b.Action = model.VerifyStored
	b.Operation = "verify-reopened"
	b.InputID = cmd.InputID
	call(b, "verify-stored-backup", bytes.Repeat([]byte{93}, 32), "VERIFIED")
	b.Action = model.HDHealth
	b.Operation = "health-reopened"
	b.InputID = ""
	call(b, "backup-health", nil, "HEALTHY")
	// Re-importing an existing encrypted file must converge with its original inventory row.
	b.Action = model.VerifyStored
	b.Operation = "import-existing-v1"
	b.InputID = cmd.InputID
	call(b, "verify-stored-backup", bytes.Repeat([]byte{93}, 32), "VERIFIED", pkg.Bytes())
	b.Operation = "wrong-import-key"
	call(b, "verify-stored-backup", bytes.Repeat([]byte{45}, 32), "VERIFY_FAILED", pkg.Bytes())
	b.Action = model.HDHealth
	b.Operation = "health-after-wrong-import-key"
	b.InputID = ""
	call(b, "backup-health", nil, "VERIFY_FAILED")
	b.InputID = ""
	b.Action = model.BackupList
	b.ExpectedVersion = 0
	b.PackageHash = [32]byte{}
	b.Limit = 1
	b.Operation = "list-reopened"
	req := f.request(t, b)
	body, _ := f.c.EncodeManagement(b)
	proof, _ := f.id.EncodeSignedOwnerCommand(req.Proof)
	raw, _ := json.Marshal(map[string][]byte{"body": body, "proof": proof})
	request := httptest.NewRequest("POST", "/v1/admin/wallets/"+string(b.Wallet)+":list-backups", bytes.NewReader(raw))
	request.Header.Set("Content-Type", "application/json")
	rw := httptest.NewRecorder()
	h.ServeHTTP(rw, request)
	var inventory model.Result
	if json.Unmarshal(rw.Body.Bytes(), &inventory) != nil || len(inventory.Backups) != 1 || inventory.Backups[0].PackageID != hex.EncodeToString(cmd.PackageHash[:]) {
		t.Fatal("reopened file not listed", rw.Code)
	}
}
