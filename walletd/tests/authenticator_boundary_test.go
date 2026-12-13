package tests

import (
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	authports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/auth"
	"reflect"
	"testing"
)

func TestAuthenticatorsOnlyReturnReadOnlyPrincipalContexts(t *testing.T) {
	principal := reflect.TypeFor[identitymodel.PrincipalContext]()
	for _, port := range []reflect.Type{reflect.TypeFor[authports.AgentAuthenticator](), reflect.TypeFor[authports.OwnerAuthenticator](), reflect.TypeFor[authports.PeerAuthenticator]()} {
		for i := range port.NumMethod() {
			m := port.Method(i)
			if m.Type.NumIn() != 2 || m.Type.In(1).Kind() != reflect.Struct || m.Type.In(1).PkgPath() != modulePath+"/internal/domain/identity" || m.Type.NumOut() != 2 || m.Type.Out(0) != principal || m.Type.Out(1) != reflect.TypeFor[error]() {
				t.Fatal("authenticator accepts raw claims/key/options or returns mutable DTO")
			}
		}
	}
	for i := range principal.NumMethod() {
		m := principal.Method(i)
		if m.Type.NumIn() != 0 || m.Type.NumOut() != 1 {
			t.Fatal("principal exposes mutator/callback")
		}
		out := m.Type.Out(0)
		if out.Kind() == reflect.Pointer || out.Kind() == reflect.Map || out.Kind() == reflect.Interface || out.Kind() == reflect.Func || out.Kind() == reflect.Chan {
			t.Fatal("principal hides mutable capability")
		}
		if out.Kind() == reflect.Slice && (m.Name != "Scopes" || out != reflect.TypeFor[[]string]()) {
			t.Fatal("principal exports arbitrary buffer")
		}
	}
}
