package tests

import (
	policyapp "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/policy"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"reflect"
	"strings"
	"testing"

	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	policymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/policy"
	protocolports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
)

func TestPolicyManifestPortsRemainTypedAndVerificationOnly(t *testing.T) {
	codec := reflect.TypeFor[protocolports.PolicyManifestCodec]()
	for i := range codec.NumMethod() {
		m := codec.Method(i)
		if m.Type.NumIn() != 1 || m.Type.NumOut() != 2 || m.Type.Out(1) != reflect.TypeFor[error]() {
			t.Fatal("policy codec added configurable algorithm/domain or unreviewed output", m.Name)
		}
		input := m.Type.In(0)
		switch {
		case strings.HasPrefix(m.Name, "Decode"):
			if input != reflect.TypeFor[[]byte]() {
				t.Fatal("decode accepts arbitrary input")
			}
		case m.Name == "HashRules":
			if input != reflect.TypeFor[policymodel.Rules]() {
				t.Fatal("rules hash accepts arbitrary value")
			}
		default:
			if input != reflect.TypeFor[policymodel.Manifest]() && input != reflect.TypeFor[policymodel.SignedManifest]() {
				t.Fatal("untyped policy encoding", m.Name)
			}
		}
	}
	signatures := reflect.TypeFor[protocolports.PolicyManifestSignatures]()
	if signatures.NumMethod() != 1 {
		t.Fatal("policy signature port gained signing/secret methods")
	}
	m := signatures.Method(0)
	if m.Name != "VerifyPolicyManifest" || m.Type.NumIn() != 3 || m.Type.In(1) != reflect.TypeFor[identitymodel.IdentityPublicKey]() || m.Type.In(2) != reflect.TypeFor[policymodel.SignedManifest]() || m.Type.NumOut() != 1 || m.Type.Out(0) != reflect.TypeFor[error]() {
		t.Fatal("policy verification accepts an arbitrary digest or returns authority")
	}
	for _, edge := range [][3]string{{"domain", "core", "policy"}, {"domain", "identity", "policy"}, {"domain", "evm", "policy"}, {"application", "policy", "keyruntime"}, {"application", "policy", "auth"}, {"ports", "protocol", "storage"}} {
		if moduleImportAllowed(edge[0], edge[1], edge[2]) {
			t.Fatal("reverse or stateful policy dependency", edge)
		}
	}
}

func TestAgentBindingIsOnlyATransactionParticipant(t *testing.T) {
	service := reflect.TypeFor[*policyapp.AgentBindings]()
	if service.Implements(reflect.TypeFor[storageports.UnitOfWork]()) {
		t.Fatal("binding participant acquired its own commit boundary")
	}
	for i := range service.NumMethod() {
		m := service.Method(i)
		if m.Name != "Prepare" && m.Name != "Apply" {
			t.Fatal("standalone binding/permission entrypoint added", m.Name)
		}
		if m.Type.NumIn() != 5 || m.Type.In(2) != reflect.TypeFor[storageports.TxPorts]() {
			t.Fatal("binding operation escaped caller transaction")
		}
	}
	for _, method := range []string{"MarshalJSON", "MarshalText", "MarshalBinary", "GobEncode"} {
		if _, ok := reflect.TypeFor[*policyapp.BindingPreparation]().MethodByName(method); !ok {
			t.Fatal("prepared authority became serializable", method)
		}
	}
}
