package tests

import (
	"reflect"
	"testing"

	walletmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	walletports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/wallet"
)

func TestRecoveryCandidateContainsOnlyCiphertextAndPublicFacts(t *testing.T) {
	candidate := reflect.TypeFor[walletmodel.LocalHDRestoreCandidate]()
	for _, typ := range []reflect.Type{candidate, reflect.TypeFor[walletmodel.LocalHDBackupMetadata](), reflect.TypeFor[walletmodel.LocalHDBackupIdentity]()} {
		if v := secretBoundaryViolations(typ); len(v) != 0 {
			t.Fatal("recovery public result contains secrets or capabilities", v)
		}
	}
	for _, typ := range []reflect.Type{reflect.TypeFor[walletmodel.LocalHDBackupRequest](), reflect.TypeFor[walletmodel.LocalHDRestoreRequest]()} {
		if len(secretBoundaryViolations(typ)) == 0 {
			t.Fatal("recovery request may cross storage boundary")
		}
	}
	for _, name := range []string{"Verified", "BackupReady", "Active", "CanSign", "ClearQuota", "Seed", "RecoveryKey", "WDK"} {
		if _, ok := candidate.FieldByName(name); ok {
			t.Fatal("restore candidate exposes activation shortcut or plaintext", name)
		}
	}
	service := reflect.TypeFor[walletports.LocalHDBackupService]()
	if service.NumMethod() != 3 {
		t.Fatal("unexpected backup lifecycle surface")
	}
	for i := range service.NumMethod() {
		name := service.Method(i).Name
		if name != "Create" && name != "Verify" && name != "Restore" {
			t.Fatal("backup service can activate or reset ledger")
		}
	}
}
