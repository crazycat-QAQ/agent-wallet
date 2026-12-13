package tests

import (
	"reflect"
	"testing"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/wallet"
	walletmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	walletports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/wallet"
)

func TestBackupReadinessFactsAreNotCallerGrantedAuthority(t *testing.T) {
	request := reflect.TypeFor[walletmodel.LocalHDBackupReadyRequest]()
	for _, name := range []string{"Verified", "BackupReady", "Active", "ExpectedIdentity", "SourceHash", "SkipVerify"} {
		if _, ok := request.FieldByName(name); ok {
			t.Fatal("request can inject verification authority", name)
		}
	}
	if len(secretBoundaryViolations(request)) == 0 {
		t.Fatal("readiness request with lease may enter storage")
	}
	for _, typ := range []reflect.Type{reflect.TypeFor[walletmodel.LocalHDBackupVerification](), reflect.TypeFor[walletmodel.LocalHDBackupReadyResult]()} {
		if v := secretBoundaryViolations(typ); len(v) != 0 {
			t.Fatal("public backup checkpoint contains a secret", v)
		}
	}
	port := reflect.TypeFor[walletports.LocalHDBackupReadinessService]()
	if port.NumMethod() != 2 {
		t.Fatal("unexpected lifecycle method")
	}
	for i := range port.NumMethod() {
		if name := port.Method(i).Name; name != "MarkReady" && name != "Inspect" {
			t.Fatal("readiness port gained activation/restore")
		}
	}
	session := reflect.TypeFor[wallet.BackupReadinessSession]()
	for _, name := range []string{"Seed", "WDK", "Bytes", "PrivateKey", "SignHash"} {
		if _, ok := session.MethodByName(name); ok {
			t.Fatal("readiness session exposes secret material")
		}
	}
}
