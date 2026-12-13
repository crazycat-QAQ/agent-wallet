package tests

import (
	"context"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/bip39mnemonic"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	walletmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	walletports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/wallet"
	"reflect"
	"testing"
)

func TestHDHandleContractsAreOpaqueAndDistinct(t *testing.T) {
	root, child := reflect.TypeFor[walletmodel.RootKeyHandle](), reflect.TypeFor[walletmodel.ChildKeyHandle]()
	if root.AssignableTo(child) || child.AssignableTo(root) {
		t.Fatal("root and child capabilities are interchangeable")
	}
	for _, typ := range []reflect.Type{root, child} {
		allowed := map[string]bool{"Destroy": true, "Cleared": true, "Format": true, "LogValue": true, "MarshalJSON": true, "MarshalText": true, "MarshalBinary": true, "GobEncode": true}
		binding := "RootBinding"
		want := reflect.TypeFor[walletmodel.RootKeyBinding]()
		if typ == child {
			binding, want = "ChildBinding", reflect.TypeFor[walletmodel.ChildKeyBinding]()
		}
		allowed[binding] = true
		if typ.NumMethod() != len(allowed) {
			t.Fatal("handle contract lost a safety method or added a new capability")
		}
		for i := range typ.NumMethod() {
			if !allowed[typ.Method(i).Name] {
				t.Fatal("HD handle exposes an unreviewed capability")
			}
		}
		method, _ := typ.MethodByName(binding)
		if method.Type.NumIn() != 0 || method.Type.NumOut() != 1 || method.Type.Out(0) != want {
			t.Fatal("HD handle binding is not public typed metadata")
		}
		cleared, _ := typ.MethodByName("Cleared")
		if cleared.Type.NumIn() != 0 || cleared.Type.NumOut() != 1 || cleared.Type.Out(0) != reflect.TypeFor[<-chan struct{}]() {
			t.Fatal("HD handle does not expose physical cleanup completion")
		}
		if len(secretBoundaryViolations(typ)) == 0 {
			t.Fatal("storage boundary accepts an HD key capability")
		}
	}
}

func TestMnemonicGeneratorHasNoPublicEntropyOrPlaintextOverride(t *testing.T) {
	generator := reflect.TypeFor[walletports.MnemonicGenerator]()
	if generator.NumMethod() != 1 {
		t.Fatal("generation acquired an unexpected capability")
	}
	method, found := generator.MethodByName("Generate")
	if !found || method.Type.NumIn() != 1 || method.Type.In(0) != reflect.TypeFor[context.Context]() || method.Type.NumOut() != 2 || method.Type.Out(0) != reflect.TypeFor[walletmodel.GeneratedMnemonicMaterial]() || method.Type.Out(1) != reflect.TypeFor[error]() {
		t.Fatal("generation accepts caller entropy or returns unreviewed plaintext")
	}
	if reflect.TypeFor[bip39mnemonic.Generator]().NumField() != 0 {
		t.Fatal("public generator acquired configurable randomness or crypto state")
	}
	material := reflect.TypeFor[walletmodel.GeneratedMnemonicMaterial]()
	if len(secretBoundaryViolations(material)) == 0 {
		t.Fatal("generated secrets may cross the storage boundary")
	}
}

func TestMnemonicCodecContractUsesOnlyOwnedSecretValues(t *testing.T) {
	codec := reflect.TypeFor[walletports.MnemonicCodec]()
	if codec.NumMethod() != 4 {
		t.Fatal("unexpected mnemonic capability")
	}
	secret := reflect.TypeFor[secretmodel.SecretBytes]()
	for _, name := range []string{"EncodeEntropy", "DecodeMnemonic", "DeriveSeed"} {
		method, ok := codec.MethodByName(name)
		inputs := 2
		if name == "DeriveSeed" {
			inputs = 3
		}
		if !ok || method.Type.NumIn() != inputs || method.Type.In(0) != reflect.TypeFor[context.Context]() || method.Type.In(1) != secret || method.Type.NumOut() != 2 || method.Type.Out(0) != secret || method.Type.Out(1) != reflect.TypeFor[error]() {
			t.Fatal("mnemonic port accepts or returns an unreviewed plaintext representation")
		}
		if inputs == 3 && method.Type.In(2) != reflect.TypeFor[*secretmodel.SecretBytes]() {
			t.Fatal("empty and unavailable passphrases cannot be distinguished")
		}
	}
	format, _ := codec.MethodByName("Format")
	if format.Type.NumIn() != 0 || format.Type.NumOut() != 1 || format.Type.Out(0) != reflect.TypeFor[walletmodel.MnemonicFormat]() {
		t.Fatal("mnemonic encoding metadata is not explicit")
	}
}

func TestMnemonicMaterialImportBoundary(t *testing.T) {
	importer := reflect.TypeFor[walletports.MnemonicMaterialImporter]()
	method, found := importer.MethodByName("Import")
	if importer.NumMethod() != 1 || !found || method.Type.NumIn() != 3 || method.Type.In(0) != reflect.TypeFor[context.Context]() || method.Type.In(1) != reflect.TypeFor[secretmodel.SecretBytes]() || method.Type.In(2) != reflect.TypeFor[*secretmodel.SecretBytes]() || method.Type.NumOut() != 2 || method.Type.Out(0) != reflect.TypeFor[walletmodel.ImportedMnemonicMaterial]() || method.Type.Out(1) != reflect.TypeFor[error]() {
		t.Fatal("import boundary exposes unreviewed inputs or plaintext results")
	}
	if reflect.TypeFor[bip39mnemonic.BIP39MnemonicCodec]().NumField() != 0 || reflect.TypeFor[bip39mnemonic.Importer]().NumField() != 0 {
		t.Fatal("codec/importer acquired configurable profile or dependency fields")
	}
	if len(secretBoundaryViolations(reflect.TypeFor[walletmodel.ImportedMnemonicMaterial]())) == 0 {
		t.Fatal("imported secrets may cross storage boundary")
	}
}

func TestHDProductionDerivationExposesNoRawPrivateOperation(t *testing.T) {
	deriver := reflect.TypeFor[walletports.BIP32Deriver]()
	allowed := map[string]bool{"OpenRoot": true, "DerivePublic": true, "DerivePrivateHandle": true}
	if deriver.NumMethod() != len(allowed) {
		t.Fatal("unexpected derivation capability")
	}
	for i := range deriver.NumMethod() {
		if !allowed[deriver.Method(i).Name] {
			t.Fatal("unreviewed derivation entry point")
		}
	}
	m, _ := deriver.MethodByName("DerivePrivateHandle")
	child := reflect.TypeFor[walletmodel.ChildKeyHandle]()
	if m.Type.NumOut() != 1 || m.Type.Out(0) != reflect.TypeFor[error]() || m.Type.NumIn() != 4 || m.Type.In(3).Kind() != reflect.Func || m.Type.In(3).NumIn() != 1 || m.Type.In(3).In(0) != child {
		t.Fatal("private derivation must be scoped to a typed callback")
	}
	service := reflect.TypeFor[walletports.LocalHDDerivationService]()
	if service.NumMethod() != 2 {
		t.Fatal("derivation service unexpectedly signs or exports secrets")
	}
	public := reflect.TypeFor[walletmodel.DerivedPublicKey]()
	publicStorageBuffers[public] = map[string]bool{"PublicKey": true}
	defer delete(publicStorageBuffers, public)
	if v := secretBoundaryViolations(public); len(v) != 0 {
		t.Fatal("public result contains a secret/capability", v)
	}
	if len(secretBoundaryViolations(reflect.TypeFor[walletmodel.LocalHDDeriveRequest]())) == 0 {
		t.Fatal("request bearer lease may enter storage")
	}
}
