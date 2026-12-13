package tests

import (
	"context"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	authports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/auth"
	"reflect"
	"testing"
)

func TestAPIAuthorizerRequiresAuthenticatedIdentityAndReturnsNoCapability(t *testing.T) {
	port := reflect.TypeFor[authports.APIAuthorizer]()
	if port.NumMethod() != 1 {
		t.Fatal("authorizer exposes configuration or bypass methods")
	}
	m := port.Method(0)
	if m.Name != "Authorize" || m.Type.NumIn() != 4 || m.Type.In(0) != reflect.TypeFor[context.Context]() || m.Type.In(1) != reflect.TypeFor[identitymodel.PrincipalContext]() || m.Type.In(2) != reflect.TypeFor[identitymodel.APIAction]() || m.Type.In(3) != reflect.TypeFor[identitymodel.MessageResource]() || m.Type.NumOut() != 1 || m.Type.Out(0) != reflect.TypeFor[error]() {
		t.Fatal("authorizer accepts unverified claims/rules or publishes a reusable permission")
	}
	// No transport, arbitrary body or callback can be hidden in its explicit DTO.
	for _, typ := range []reflect.Type{reflect.TypeFor[identitymodel.MessageResource](), reflect.TypeFor[identitymodel.APIPermission]()} {
		for i := 0; i < typ.NumField(); i++ {
			switch typ.Field(i).Type.Kind() {
			case reflect.Interface, reflect.Func, reflect.Map, reflect.Pointer, reflect.Slice:
				t.Fatal("permission/resource hides a transport or capability")
			}
		}
	}
}
