package tests

import (
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	keyports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/keys"
	protocolports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
	"reflect"
	"testing"
)

func TestCredentialRotationUsesTypedOwnerProofsAndPublicResults(t *testing.T) {
	port := reflect.TypeFor[keyports.CredentialRotationService]()
	if port.NumMethod() != 4 {
		t.Fatal("rotation API gained a raw mutation/bypass")
	}
	for i := 0; i < port.NumMethod(); i++ {
		m := port.Method(i)
		if m.Type.NumIn() != 2 || m.Type.In(1).Kind() != reflect.Struct || m.Type.In(1).PkgPath() != modulePath+"/internal/domain/identity" || m.Type.NumOut() != 2 || m.Type.Out(0) != reflect.TypeFor[identitymodel.CredentialRotationResult]() {
			t.Fatal("rotation accepts raw callbacks/key material or publishes a capability")
		}
	}
	if problems := secretBoundaryViolations(reflect.TypeFor[identitymodel.CredentialRotationRecord]()); len(problems) != 0 {
		t.Fatal(problems)
	}
	for _, name := range []string{"SignDeviceRotation", "Derive", "Seed", "SignHash"} {
		if _, ok := reflect.TypeFor[identitymodel.DeviceKeyHandle]().MethodByName(name); ok {
			t.Fatal("normal Device handle gained raw/lifecycle signing")
		}
	}
	signer := reflect.TypeFor[protocolports.DeviceRotationSignatures]()
	if signer.NumMethod() != 2 {
		t.Fatal("rotation signer gained arbitrary signing")
	}
}
