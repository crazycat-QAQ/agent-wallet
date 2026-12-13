package tests

import (
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	authports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/auth"
	"reflect"
	"testing"
)

func TestReplayUsesAuthenticatedProofAndTransactionBoundEffects(t *testing.T) {
	port := reflect.TypeFor[authports.ReplayGuard]()
	if port.NumMethod() != 1 {
		t.Fatal("replay exposes standalone pre-consumption bypass")
	}
	m := port.Method(0)
	if m.Name != "Execute" || m.Type.NumIn() != 4 || m.Type.In(1) != reflect.TypeFor[identitymodel.PrincipalContext]() || m.Type.In(2) != reflect.TypeFor[identitymodel.ReplayExecution]() || m.Type.In(3) != reflect.TypeFor[authports.ReplayEffect]() || m.Type.Out(0) != reflect.TypeFor[identitymodel.ReplayResult]() {
		t.Fatal("replay accepts raw unsigned claims or mutable proof options")
	}
	principal := reflect.TypeFor[identitymodel.PrincipalContext]()
	proof, ok := principal.MethodByName("ReplayProof")
	if !ok || proof.Type.NumIn() != 0 || proof.Type.Out(0) != reflect.TypeFor[identitymodel.ReplayProof]() {
		t.Fatal("replay proof is not bound to immutable principal")
	}
}
