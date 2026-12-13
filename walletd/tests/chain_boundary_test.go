package tests

import (
	"context"
	"reflect"
	"strings"
	"testing"

	domainaddress "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/address"
	domainchain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	domainevm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	chainports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/chain"
	evmports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/evm"
)

func TestChainValidationPortAndModelTypesRemainOwnedAndTyped(t *testing.T) {
	contextType := reflect.TypeFor[context.Context]()
	errorType := reflect.TypeFor[error]()
	seen := make(map[reflect.Type]bool)
	var inspect func(reflect.Type)
	inspect = func(typ reflect.Type) {
		if seen[typ] || typ == contextType || typ == errorType {
			return
		}
		seen[typ] = true
		if pkg := typ.PkgPath(); pkg != "" && !strings.HasPrefix(pkg, modulePath+"/internal/domain/") && !strings.HasPrefix(pkg, modulePath+"/internal/ports/") {
			t.Errorf("vendor/infrastructure type escaped chain contract: %s", pkg)
		}
		switch typ.Kind() {
		case reflect.Pointer, reflect.Array, reflect.Slice:
			inspect(typ.Elem())
		case reflect.Struct:
			for index := range typ.NumField() {
				inspect(typ.Field(index).Type)
			}
		case reflect.Interface:
			if typ.NumMethod() == 0 {
				t.Error("untyped any contract")
			}
			for index := range typ.NumMethod() {
				inspect(typ.Method(index).Type)
			}
		case reflect.Func:
			for index := range typ.NumIn() {
				inspect(typ.In(index))
			}
			for index := range typ.NumOut() {
				inspect(typ.Out(index))
			}
		case reflect.String, reflect.Bool, reflect.Uint8, reflect.Uint32, reflect.Uint64:
		default:
			t.Errorf("unbounded/dynamic/platform-dependent contract type: %s", typ)
		}
	}
	for _, typ := range []reflect.Type{reflect.TypeFor[chainports.Profile](), reflect.TypeFor[chainports.ProfileResolver](), reflect.TypeFor[evmports.IntentValidator](), reflect.TypeFor[evmports.PlanCodec](), reflect.TypeFor[evmports.PublicKeyAddressCodec](), reflect.TypeFor[evmports.EIP1559UnsignedCodec](), reflect.TypeFor[evmports.SignatureAdapter](), reflect.TypeFor[evmports.SignatureAssembler](), reflect.TypeFor[evmports.SignedPayloadCodec](), reflect.TypeFor[evmports.ReadOnlyRPC](), reflect.TypeFor[evmports.ChainEvidenceVerifier]()} {
		inspect(typ)
	}
}

func TestChainValidationFieldsAndOperationsDoNotAcquireTransactionAuthority(t *testing.T) {
	cases := []struct {
		typ    reflect.Type
		fields string
	}{
		{reflect.TypeFor[domainchain.Ref](), "Namespace Reference"},
		{reflect.TypeFor[domainchain.Selection](), "Chain Profile"},
		{reflect.TypeFor[domainchain.ProfileRef](), "ID RulesVersion"},
		{reflect.TypeFor[domainchain.Descriptor](), "Ref Namespace Signing DerivationScheme"},
		{reflect.TypeFor[domainchain.PlanBinding](), "Selection Wallet AddressID KeyRef BackendID DerivationScheme DerivationPath RootIdentityHash"},
		{reflect.TypeFor[domainaddress.Ref](), "Wallet AddressID"},
		{reflect.TypeFor[domainevm.IntentScope](), "FeeSelection Units FeeContract Selection From"},
		{reflect.TypeFor[domainevm.NativeTransferFields](), "Scope To Amount Fees"},
		{reflect.TypeFor[domainevm.ERC20TransferFields](), "Scope TokenContract To Amount Fees"},
		{reflect.TypeFor[domainevm.TrustedContractCallFields](), "Scope ContractAddress NativeValue Calldata Fees"},
		{reflect.TypeFor[domainevm.EIP1559FeeBounds](), "MaxGasLimit MaxFeePerGas MaxPriorityFeePerGas"},
		{reflect.TypeFor[domainevm.PlanHeader](), "Binding PlanVersion ParserVersion"},
		{reflect.TypeFor[domainevm.EIP1559Parameters](), "Quote Units FeeContract From Nonce GasLimit MaxFeePerGas MaxPriorityFeePerGas"},
	}
	for _, item := range cases {
		var fields []string
		for index := range item.typ.NumField() {
			fields = append(fields, item.typ.Field(index).Name)
		}
		if strings.Join(fields, " ") != item.fields {
			t.Errorf("review intent/common-field contract before extending %s", item.typ)
		}
	}
	for _, typ := range []reflect.Type{reflect.TypeFor[chainports.Profile](), reflect.TypeFor[chainports.ProfileResolver](), reflect.TypeFor[evmports.IntentValidator](), reflect.TypeFor[evmports.PublicKeyAddressCodec]()} {
		for index := range typ.NumMethod() {
			name := typ.Method(index).Name
			if strings.Contains(name, "Sign") || strings.Contains(name, "Broadcast") || strings.Contains(name, "Unlock") || strings.Contains(name, "Authorize") || strings.Contains(name, "Approve") {
				t.Fatal("validation port gained authority", name)
			}
		}
	}
	for _, typ := range []reflect.Type{reflect.TypeFor[evmports.SignatureAssembler](), reflect.TypeFor[evmports.SignedPayloadCodec]()} {
		for index := range typ.NumMethod() {
			name := typ.Method(index).Name
			for _, forbidden := range []string{"Broadcast", "SendTransaction", "RPC", "Resign", "SignHash", "SignDigest"} {
				if strings.Contains(name, forbidden) {
					t.Fatal("assembly/output port gained forbidden network/signing authority", name)
				}
			}
		}
	}
	for _, typ := range []reflect.Type{reflect.TypeFor[domainevm.EVMNativeTransferIntent](), reflect.TypeFor[domainevm.ERC20TransferIntent](), reflect.TypeFor[domainevm.EVMTrustedContractCallIntent](), reflect.TypeFor[domainevm.TransactionPlan](), reflect.TypeFor[domainevm.TransactionSignature](), reflect.TypeFor[domainevm.AssembledTransaction](), reflect.TypeFor[domainevm.SignedPayload](), reflect.TypeFor[domainevm.TransactionHash]()} {
		for index := range typ.NumField() {
			if typ.Field(index).IsExported() {
				t.Fatal("mutable intent field")
			}
		}
	}
}
