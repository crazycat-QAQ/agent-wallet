//go:build linux || darwin

package sqlite

import (
	"context"
	"crypto/sha256"
	"errors"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	walletmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"sync"
	"testing"
)

func hdRootFixture(id string) walletmodel.LocalHDRootRecord {
	return walletmodel.LocalHDRootRecord{Creation: walletmodel.LocalHDCreation{Binding: walletmodel.RootKeyBinding{Ref: repoWallet(id).Ref, KeyRef: "key-" + id}, CreationID: domaincore.OperationID("creation-" + id), Kind: walletmodel.LocalHDImport, CreatedAt: repoVersion().CreatedAt}, BackendID: walletmodel.LocalHDBackendID, Root: walletmodel.LocalHDRootIdentity{Curve: walletmodel.LocalHDCurve, PublicKey: [33]byte{2, 1}, ChainCode: [32]byte{9}}, Encoding: walletmodel.MnemonicFormat{Wordlist: walletmodel.BIP39EnglishWordlist, Version: 1}, DataKeyVersion: 1}
}

func stageHDRootParents(t *testing.T, s *Store, r walletmodel.LocalHDRootRecord) {
	t.Helper()
	checkError(t, s.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error {
		op := repoOperation(string(r.Creation.CreationID))
		if e := tx.Operations().Create(tx.Context(), op); e != nil {
			return e
		}
		op.State = domaincore.OperationRunning
		op.RecordVersion = bump(op.RecordVersion)
		if e := tx.Operations().CompareAndSet(tx.Context(), 1, op); e != nil {
			return e
		}
		if e := tx.LocalHD().CreateReservation(tx.Context(), r.Creation); e != nil {
			return e
		}
		w := repoWallet(string(r.Creation.Binding.Ref.WalletID))
		if e := tx.Wallets().Create(tx.Context(), w); e != nil {
			return e
		}
		w.State = domaincore.WalletMaterialStaged
		w.RecordVersion = bump(w.RecordVersion)
		return tx.Wallets().CompareAndSet(tx.Context(), 1, w)
	}), nil)
}

func TestExistingHDRootRejectsMPCOwnership(t *testing.T) {
	s := openStore(t, storeOptions(t))
	initializeRepo(t, s, domaincore.RoleLocal)
	root := hdRootFixture("legacy")
	stageHDRootParents(t, s, root)
	checkError(t, s.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error { return tx.LocalHD().CreateRoot(tx.Context(), root) }), nil)
	ctx := context.Background()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	chain := sha256.Sum256(root.Root.ChainCode[:])
	checkError(t, checkLocalHDRoot(ctx, tx, root.Creation.Binding.Ref.InstanceID, root.Root.PublicKey, chain), domaincore.ErrAlreadyExists)
	chain[0] ^= 1
	checkError(t, checkLocalHDRoot(ctx, tx, root.Creation.Binding.Ref.InstanceID, root.Root.PublicKey, chain), nil)
}
func TestLocalHDRepositoryScopeLifetimeAndFullRootOwnership(t *testing.T) {
	s := openStore(t, storeOptions(t))
	initializeRepo(t, s, domaincore.RoleLocal)
	a, b := hdRootFixture("a"), hdRootFixture("b")
	stageHDRootParents(t, s, a)
	stageHDRootParents(t, s, b)
	var escaped storageports.LocalHDRepository
	checkError(t, s.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error {
		escaped = tx.LocalHD()
		ctx := tx.Context()
		if e := escaped.CreateRoot(ctx, a); e != nil {
			return e
		}
		got, e := escaped.FindRoot(ctx, "instance-1", a.Root)
		if e != nil {
			return e
		}
		if got != a {
			t.Fatal("full ownership changed")
		}
		checkError(t, escaped.CreateRoot(ctx, b), domaincore.ErrAlreadyExists)
		foreign, e := escaped.FindRoot(ctx, "foreign", a.Root)
		checkError(t, e, domaincore.ErrScopeMismatch)
		if foreign != (walletmodel.LocalHDRootRecord{}) {
			t.Fatal("foreign root leaked")
		}
		// Equal public key but DIFFERENT chain code is another full root.
		b.Root.ChainCode[31] = 1
		return escaped.CreateRoot(ctx, b)
	}), nil)
	_, e := escaped.GetRoot(context.Background(), a.Creation.Binding.Ref)
	checkError(t, e, domaincore.ErrTransactionClosed)
	// Archival does not release ownership to another wallet/creation ID.
	checkError(t, s.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error {
		w, e := tx.Wallets().Get(tx.Context(), a.Creation.Binding.Ref)
		if e != nil {
			return e
		}
		for _, state := range []domaincore.WalletState{domaincore.WalletBackupReady, domaincore.WalletCommitting, domaincore.WalletActive, domaincore.WalletArchived} {
			old := w.Version
			w.State = state
			w.RecordVersion = bump(w.RecordVersion)
			if e = tx.Wallets().CompareAndSet(tx.Context(), old, w); e != nil {
				return e
			}
		}
		got, e := tx.LocalHD().FindRoot(tx.Context(), a.Creation.Binding.Ref.InstanceID, a.Root)
		if e != nil {
			return e
		}
		if got != a {
			t.Fatal("archive released root")
		}
		return nil
	}), nil)
	c := hdRootFixture("c")
	stageHDRootParents(t, s, c)
	checkError(t, s.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error { return tx.LocalHD().CreateRoot(tx.Context(), c) }), domaincore.ErrAlreadyExists)
}

func TestLocalHDRawConcurrentUniquenessCannotBeBypassed(t *testing.T) {
	opts := storeOptions(t)
	opts.MaxOpenConns = 2
	s := openStore(t, opts)
	initializeRepo(t, s, domaincore.RoleLocal)
	a, b := hdRootFixture("a"), hdRootFixture("b")
	stageHDRootParents(t, s, a)
	stageHDRootParents(t, s, b)
	start := make(chan struct{})
	results := make(chan error, 2)
	var wg sync.WaitGroup
	// Intentionally bypass application prechecks and repositories to test the
	// database invariant itself on separate pooled connections.
	for _, r := range []walletmodel.LocalHDRootRecord{a, b} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, e := s.db.Exec("INSERT INTO local_hd_roots (instance_id,wallet_id,key_ref,"+rootColumns+") VALUES(?,?,?,?,?,?,?,?,?,?,?,?)", r.Creation.Binding.Ref.InstanceID, r.Creation.Binding.Ref.WalletID, r.Creation.Binding.KeyRef, r.Creation.CreationID, r.BackendID, r.Root.Curve, r.Root.PublicKey[:], r.Root.ChainCode[:], r.Encoding.Wordlist, 1, 0, 1)
			results <- e
		}()
	}
	close(start)
	wg.Wait()
	close(results)
	passed, rejected := 0, 0
	for e := range results {
		if e == nil {
			passed++
		} else {
			requireConstraint(t, e)
			rejected++
		}
	}
	if passed != 1 || rejected != 1 {
		t.Fatal("concurrent duplicate escaped unique constraint")
	}
	var count int
	checkError(t, s.db.QueryRow("SELECT count(*) FROM local_hd_roots").Scan(&count), nil)
	if count != 1 {
		t.Fatal("duplicate root rows")
	}
}

func TestLocalHDReopenPreservesExistingMetadataAndHistory(t *testing.T) {
	opts := storeOptions(t)
	initialStore := openStore(t, opts)
	initializeRepo(t, initialStore, domaincore.RoleLocal)
	wallet := repoWallet("existing")
	checkError(t, initialStore.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error { return tx.Wallets().Create(tx.Context(), wallet) }), nil)
	s := reopenBaselineStore(t, initialStore, opts)
	checkError(t, s.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error {
		got, e := tx.Wallets().Get(tx.Context(), wallet.Ref)
		if e != nil {
			return e
		}
		if got != wallet {
			t.Fatal("reopen changed wallet")
		}
		_, e = tx.LocalHD().GetRoot(tx.Context(), wallet.Ref)
		if !errors.Is(e, domaincore.ErrNotFound) {
			return domaincore.ErrStorageFailure
		}
		return tx.LocalHD().CheckRootCoverage(tx.Context(), wallet.Ref.InstanceID)
	}), domaincore.ErrStorageFailure)
	for _, table := range []string{"local_hd_creations", "local_hd_roots"} {
		var strict, count int
		checkError(t, s.db.QueryRow("SELECT strict FROM pragma_table_list WHERE name=?", table).Scan(&strict), nil)
		checkError(t, s.db.QueryRow("SELECT count(*) FROM "+table).Scan(&count), nil)
		if strict != 1 || count != 0 {
			t.Fatal("reopen invented ownership or relaxed schema")
		}
	}
	checkError(t, s.IntegrityCheck(context.Background()), nil)
}
