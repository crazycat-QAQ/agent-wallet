package tests

import (
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	protocolports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
	"reflect"
	"strings"
	"testing"
)

func TestIdentitySigningPortIsDeviceOnlyAndTyped(t *testing.T) {
	port := reflect.TypeFor[protocolports.IdentitySignatures]()
	for i := range port.NumMethod() {
		m := port.Method(i)
		if strings.HasPrefix(m.Name, "Sign") {
			if m.Name != "SignPeerEnvelope" || m.Type.NumIn() != 3 || m.Type.In(1) != reflect.TypeFor[secretmodel.SecretBytes]() || m.Type.In(2) != reflect.TypeFor[identitymodel.PeerEnvelope]() {
				t.Fatal("identity port added arbitrary/Owner/Agent signing")
			}
		}
		if strings.HasPrefix(m.Name, "Verify") {
			if m.Type.NumIn() != 3 || m.Type.In(1) != reflect.TypeFor[identitymodel.IdentityPublicKey]() || m.Type.In(2).Kind() != reflect.Struct || m.Type.NumOut() != 1 || m.Type.Out(0) != reflect.TypeFor[error]() {
				t.Fatal("verify port accepts secret/digest or returns authority")
			}
		}
	}
}
