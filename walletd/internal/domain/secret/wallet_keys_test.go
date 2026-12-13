package secret_test

import (
	"errors"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	storagemodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/storage"
	"testing"
	"time"
)

func TestWalletKeyStateRules(t *testing.T) {
	at := time.Date(2026, 10, 9, 0, 0, 0, 1, time.UTC)
	w := storagemodel.WalletMetadata{Ref: domaincore.WalletRef{InstanceID: "instance", WalletID: "wallet"}, Mode: domaincore.WalletMPC2of2, RecordVersion: domaincore.RecordVersion{Version: 1, CreatedAt: at, UpdatedAt: at}}
	for _, state := range []domaincore.WalletState{domaincore.WalletCreatePending, domaincore.WalletMaterialStaged, domaincore.WalletBackupReady, domaincore.WalletCommitting, domaincore.WalletActive, domaincore.WalletLocked, domaincore.WalletAborting, domaincore.WalletAborted, domaincore.WalletCommitUnknown, domaincore.WalletCreateRecoveryRequired, domaincore.WalletRecoveryLocked, domaincore.WalletRefreshCommitting, domaincore.WalletArchived} {
		w.State = state
		wantCreate := error(domaincore.ErrInvalidTransition)
		if state == domaincore.WalletCreatePending {
			wantCreate = nil
		}
		if err := w.ValidateKeyCreate(); !errors.Is(err, wantCreate) {
			t.Fatalf("create state %s: %v", state, err)
		}
		wantAccess := error(domaincore.ErrInvalidTransition)
		switch state {
		case domaincore.WalletCreatePending, domaincore.WalletMaterialStaged, domaincore.WalletBackupReady, domaincore.WalletCommitting, domaincore.WalletActive:
			wantAccess = nil
		}
		if err := w.ValidateKeyAccess(); !errors.Is(err, wantAccess) {
			t.Fatalf("access state %s: %v", state, err)
		}
	}
	w.Ref.WalletID = ""
	if w.ValidateKeyAccess() == nil || w.ValidateKeyCreate() == nil {
		t.Fatal("invalid wallet accepted")
	}
}
