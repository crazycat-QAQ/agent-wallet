package tests

import (
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	keyports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/keys"
	"reflect"
	"testing"
)

func TestDeviceKeyCapabilityDoesNotExportSecretsOrGenericSigning(t *testing.T) {
	h := reflect.TypeFor[identitymodel.DeviceKeyHandle]()
	allowed := map[string]bool{"Identity": true, "SignPeerEnvelope": true, "Destroy": true, "Format": true, "LogValue": true, "MarshalJSON": true, "MarshalText": true, "MarshalBinary": true, "GobEncode": true}
	for i := range h.NumMethod() {
		if !allowed[h.Method(i).Name] {
			t.Fatalf("unreviewed device capability %s", h.Method(i).Name)
		}
	}
	sign, ok := h.MethodByName("SignPeerEnvelope")
	if !ok || sign.Type.NumIn() != 2 || sign.Type.In(1) != reflect.TypeFor[identitymodel.PeerEnvelope]() || sign.Type.Out(0) != reflect.TypeFor[identitymodel.SignedPeerEnvelope]() {
		t.Fatal("generic signing boundary")
	}
	port := reflect.TypeFor[keyports.DeviceKeyService]()
	if port.NumMethod() != 1 {
		t.Fatal("unexpected device key service entry")
	}
	open := port.Method(0)
	if open.Name != "Open" || open.Type.NumIn() != 2 || open.Type.In(1) != reflect.TypeFor[secretmodel.InstanceUnlockLease]() || open.Type.Out(0) != h {
		t.Fatal("device service accepts secrets or caller key")
	}
}
