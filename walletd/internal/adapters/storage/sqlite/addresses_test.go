//go:build linux || darwin

package sqlite

import (
	"context"
	address "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/address"
	chain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/storage"
	wallet "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	ports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"testing"
)

func addressFixture(root wallet.LocalHDRootRecord, op string, index uint32) address.Record {
	h, _ := root.Root.Hash()
	s := address.Scope{Wallet: root.Creation.Binding.Ref, Selection: chain.Selection{Chain: chain.Ref{Namespace: evm.Namespace, Reference: "1"}, Profile: evm.Descriptor().Ref}, KeyRef: root.Creation.Binding.KeyRef, RootIdentityHash: h, BackendID: root.BackendID, Scheme: evm.DerivationScheme, Prefix: evm.DefaultAllocationPrefix()}
	p, _ := s.Path(index)
	return address.Record{Ref: address.Ref{Wallet: s.Wallet, AddressID: op}, OperationID: core.OperationID(op), Scope: s, Index: index, Path: p, PublicKey: [33]byte{2, 1}, NormalizedAddress: "0x0000000000000000000000000000000000000001", State: address.StateAllocated, Version: 1, CreatedAt: repoVersion().CreatedAt}
}
func addressParents(t *testing.T, s *Store, id string) wallet.LocalHDRootRecord {
	t.Helper()
	root := hdRootFixture(id)
	root.Root.ChainCode[31] = byte(id[len(id)-1])
	stageHDRootParents(t, s, root)
	checkError(t, s.WithinTransaction(context.Background(), func(tx ports.TxPorts) error { return tx.LocalHD().CreateRoot(tx.Context(), root) }), nil)
	return root
}
func TestAddressRepositoryAtomicOwnershipCASAndLifetime(t *testing.T) {
	ctx := context.Background()
	s := openStore(t, storeOptions(t))
	initializeRepo(t, s, core.RoleLocal)
	a := addressParents(t, s, "address-a")
	b := addressParents(t, s, "address-b")
	v := addressFixture(a, "allocate-1", 0)
	var escaped ports.AddressRepository
	checkError(t, s.WithinTransaction(ctx, func(tx ports.TxPorts) error {
		escaped = tx.Addresses()
		c, e := escaped.Cursor(tx.Context(), v.Scope)
		if e != nil {
			return e
		}
		return escaped.Create(tx.Context(), c, v)
	}), nil)
	out, e := escaped.Get(ctx, v.Ref)
	checkError(t, e, core.ErrTransactionClosed)
	if out != (address.Record{}) {
		t.Fatal("escaped result")
	}
	checkError(t, s.WithinTransaction(ctx, func(tx ports.TxPorts) error {
		r := tx.Addresses()
		c, e := r.Cursor(tx.Context(), v.Scope)
		if e != nil {
			return e
		}
		if c.Next != 1 || c.Version != 1 {
			t.Fatal("cursor not committed")
		}
		got, e := r.GetByOperation(tx.Context(), v.Ref.Wallet.InstanceID, v.OperationID)
		if e != nil {
			return e
		}
		if got != v {
			t.Fatal("retry changed")
		}
		got, e = r.FindByAddress(tx.Context(), v.Ref.Wallet.InstanceID, v.Scope.Selection.Chain, v.NormalizedAddress)
		if e != nil || got != v {
			t.Fatal("ownership missing")
		}
		list, e := r.List(tx.Context(), v.Ref.Wallet, model.PageRequest{Limit: 1})
		if e != nil || len(list) != 1 || list[0] != v {
			t.Fatal("listing incorrect")
		}
		checkError(t, r.Create(tx.Context(), address.Cursor{Scope: v.Scope}, v), core.ErrAlreadyExists)
		duplicate := addressFixture(b, "allocate-other-wallet", 0)
		other, e := r.Cursor(tx.Context(), duplicate.Scope)
		if e != nil {
			return e
		}
		checkError(t, r.Create(tx.Context(), other, duplicate), core.ErrAlreadyExists)
		after, e := r.Cursor(tx.Context(), duplicate.Scope)
		if e != nil || after.Next != 0 {
			t.Fatal("duplicate consumed index")
		}
		next := addressFixture(a, "allocate-2", 1)
		next.NormalizedAddress = "0x0000000000000000000000000000000000000002"
		stale := c
		stale.Next = 0
		stale.Version = 0
		bad := addressFixture(a, "stale", 0)
		bad.NormalizedAddress = next.NormalizedAddress
		checkError(t, r.Create(tx.Context(), stale, bad), core.ErrVersionConflict)
		if e = r.Create(tx.Context(), c, next); e != nil {
			return e
		}
		return core.ErrInvalidArgument // entire second allocation must roll back
	}), core.ErrInvalidArgument)
	checkError(t, s.WithinTransaction(ctx, func(tx ports.TxPorts) error {
		c, e := tx.Addresses().Cursor(tx.Context(), v.Scope)
		if e != nil {
			return e
		}
		if c.Next != 1 {
			t.Fatal("rollback consumed index")
		}
		_, e = tx.Addresses().GetByOperation(tx.Context(), v.Ref.Wallet.InstanceID, "allocate-2")
		return e
	}), core.ErrNotFound)
}
func TestAddressRepositoryRejectsAliasesAndWrongRootAndRetainsArchive(t *testing.T) {
	ctx := context.Background()
	s := openStore(t, storeOptions(t))
	initializeRepo(t, s, core.RoleLocal)
	root := addressParents(t, s, "alias")
	v := addressFixture(root, "alias-op", 0)
	checkError(t, s.WithinTransaction(ctx, func(tx ports.TxPorts) error {
		for _, edit := range []func(*address.Record){func(v *address.Record) { v.NormalizedAddress = "0X0000000000000000000000000000000000000001" }, func(v *address.Record) { v.Scope.Selection.Chain.Reference = "01" }, func(v *address.Record) { v.Scope.Selection.Chain.Namespace = "other" }, func(v *address.Record) { v.Scope.RootIdentityHash[0]++ }, func(v *address.Record) { v.Scope.KeyRef = "wrong" }, func(v *address.Record) { v.Path, _ = wallet.ParseDerivationPath("m/1") }} {
			bad := v
			edit(&bad)
			if e := tx.Addresses().Create(tx.Context(), address.Cursor{Scope: bad.Scope}, bad); e == nil {
				t.Fatal("invalid binding accepted")
			}
		}
		c, e := tx.Addresses().Cursor(tx.Context(), v.Scope)
		if e != nil {
			return e
		}
		return tx.Addresses().Create(tx.Context(), c, v)
	}), nil)
	checkError(t, s.WithinTransaction(ctx, func(tx ports.TxPorts) error {
		w, e := tx.Wallets().Get(tx.Context(), v.Ref.Wallet)
		if e != nil {
			return e
		}
		for _, state := range []core.WalletState{core.WalletBackupReady, core.WalletCommitting, core.WalletActive, core.WalletArchived} {
			old := w.Version
			w.State = state
			w.RecordVersion = bump(w.RecordVersion)
			if e = tx.Wallets().CompareAndSet(tx.Context(), old, w); e != nil {
				return e
			}
		}
		got, e := tx.Addresses().FindByAddress(tx.Context(), v.Ref.Wallet.InstanceID, v.Scope.Selection.Chain, v.NormalizedAddress)
		if e != nil || got != v {
			t.Fatal("archive released ownership")
		}
		_, e = tx.Addresses().Cursor(tx.Context(), v.Scope)
		return e
	}), core.ErrInvalidTransition) // rollback archive after verifying provisional state
}
func TestAddressReopenPreservesRoot(t *testing.T) {
	ctx := context.Background()
	opts := storeOptions(t)
	initialStore := openStore(t, opts)
	initializeRepo(t, initialStore, core.RoleLocal)
	root := addressParents(t, initialStore, "reopen-address")
	s := reopenBaselineStore(t, initialStore, opts)
	var count int
	checkError(t, s.db.QueryRow("SELECT count(*) FROM wallet_addresses").Scan(&count), nil)
	if count != 0 {
		t.Fatal("reopen invented addresses")
	}
	checkError(t, s.WithinTransaction(ctx, func(tx ports.TxPorts) error {
		got, e := tx.LocalHD().GetRoot(tx.Context(), root.Creation.Binding.Ref)
		if e != nil {
			return e
		}
		if got != root {
			t.Fatal("root changed")
		}
		return nil
	}), nil)
}
