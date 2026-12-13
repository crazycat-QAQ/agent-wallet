//go:build linux || darwin

package sqlite

import (
	"bytes"
	"context"
	"os"
	"syscall"
	"testing"
	"time"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

func TestProtectorCleanupRemovesHistoricalWrappers(t *testing.T) {
	ctx := context.Background()
	opts := storeOptions(t)
	s := openStore(t, opts)
	seedSecretParents(t, s)
	i, w, _, _ := secretFixtures(t)
	oldI, oldW := bytes.Repeat([]byte("old-IDK-"), 6), bytes.Repeat([]byte("old-WDK-"), 6)
	i.WrappedIDK.Ciphertext = oldI
	w.WrappedWDK.Ciphertext = oldW
	change := receiptFixture()
	checkError(t, s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		if _, e := tx.InstanceKeys().Put(tx.Context(), i.InstanceID, nil, i); e != nil {
			return e
		}
		_, e := tx.WalletKeys().Put(tx.Context(), w.Ref, nil, w)
		return e
	}), nil)
	_, e := s.db.Exec("PRAGMA wal_checkpoint(TRUNCATE)")
	checkError(t, e, nil)
	path, e := s.directory.DatabasePath(ctx)
	checkError(t, e, nil)
	assertSamples := func(want bool) {
		t.Helper()
		db, e := os.ReadFile(path)
		checkError(t, e, nil)
		wal, e := os.ReadFile(path + "-wal")
		if !os.IsNotExist(e) {
			checkError(t, e, nil)
		}
		for _, sample := range [][]byte{oldI, oldW} {
			if (bytes.Contains(db, sample) || bytes.Contains(wal, sample)) != want {
				t.Fatal("unexpected historical ciphertext presence", want)
			}
		}
	}
	v := core.StateVersion(1)
	i.WrappedIDK.Ciphertext = bytes.Repeat([]byte{71}, 48)
	w.WrappedWDK.Ciphertext = bytes.Repeat([]byte{72}, 48)
	checkError(t, s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		if _, e := tx.InstanceKeys().Put(c, i.InstanceID, &v, i); e != nil {
			return e
		}
		if _, e := tx.WalletKeys().Put(c, w.Ref, &v, w); e != nil {
			return e
		}
		ir := change
		ir.Scope = secret.SecretScope{Kind: secret.ScopeInstance, InstanceID: i.InstanceID}
		if e := tx.PasswordChanges().Create(c, ir); e != nil {
			return e
		}
		return tx.PasswordChanges().Create(c, change)
	}), nil)
	assertSamples(true)
	native := s.connector.native
	observed := make(chan error, 1)
	s.connector.native = diskFaultDriver{native, syscall.ENOSPC, false, observed}
	if e := s.CleanProtectorHistory(ctx); e == nil {
		t.Fatal("disk-full cleanup reported success")
	}
	select {
	case e := <-observed:
		checkError(t, e, syscall.ENOSPC)
	default:
		t.Fatal("fault missed VACUUM")
	}
	s.connector.native = native
	assertSamples(true)
	// A live foreground transaction forces the first maintenance attempt to time out.
	checkError(t, s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		short, cancel := context.WithTimeout(ctx, 20*time.Millisecond)
		defer cancel()
		if e := s.CleanProtectorHistory(short); e == nil {
			t.Fatal("maintenance ran during live transaction")
		}
		complete, e := tx.PasswordChanges().CleanupComplete(tx.Context(), change.Scope, change.OperationID)
		if complete {
			t.Fatal("marked busy cleanup complete")
		}
		return e
	}), nil)
	checkError(t, s.Close(ctx), nil)
	s = openStore(t, opts)
	checkError(t, s.CleanProtectorHistory(ctx), nil)
	assertSamples(false)
	checkError(t, s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		complete, e := tx.PasswordChanges().CleanupComplete(tx.Context(), change.Scope, change.OperationID)
		if !complete {
			t.Fatal("lost cleanup marker")
		}
		if e != nil {
			return e
		}
		got, version, e := tx.WalletKeys().Get(tx.Context(), w.Ref)
		if version != 2 || !bytes.Equal(got.WrappedWDK.Ciphertext, w.WrappedWDK.Ciphertext) {
			t.Fatal("lost current wallet wrapper")
		}
		return e
	}), nil)
	checkError(t, s.CleanProtectorHistory(ctx), nil)
}
