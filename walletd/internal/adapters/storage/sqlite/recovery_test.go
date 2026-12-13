//go:build linux || darwin

package sqlite

import (
	"context"
	"errors"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/recovery"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"testing"
	"time"
)

func TestRecoveryInventoryTransactionAndScope(t *testing.T) {
	s := openStore(t, storeOptions(t))
	initializeRepo(t, s, core.RoleLocal)
	root := hdRootFixture("W1")
	stageHDRootParents(t, s, root)
	m := model.Metadata{ID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Identity: model.Identity{Kind: model.LocalHD, HD: backupIdentity(root, "test")}, CreatedAt: time.Now().UTC()}
	m.Location = m.ID
	put := func(tx storage.TxPorts) error { return tx.Recovery().PutPackage(tx.Context(), m) }
	stop := errors.New("rollback")
	if e := s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
		if e := put(tx); e != nil {
			return e
		}
		return stop
	}); !errors.Is(e, stop) {
		t.Fatal(e)
	}
	if e := s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
		_, e := tx.Recovery().Package(tx.Context(), m.Identity.Wallet(), m.ID)
		return e
	}); !errors.Is(e, core.ErrNotFound) {
		t.Fatal(e)
	}
	if e := s.WithinTransaction(context.Background(), put); e != nil {
		t.Fatal(e)
	}
	if e := s.WithinTransaction(context.Background(), put); e != nil {
		t.Fatal(e)
	}
	if e := s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
		rows, e := tx.Recovery().List(tx.Context(), m.Identity.Wallet(), "", 1)
		if e != nil {
			return e
		}
		if len(rows) != 1 || rows[0] != m {
			t.Fatal("readback")
		}
		m.Identity.HD.Binding.KeyRef = "wrong"
		return put(tx)
	}); !errors.Is(e, core.ErrIdempotencyConflict) {
		t.Fatal(e)
	}
}
