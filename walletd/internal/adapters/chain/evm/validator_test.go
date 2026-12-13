package evm_test

import (
	"context"
	"encoding/hex"
	"strings"
	"testing"

	evmadapter "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/chain/evm"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/localhd"
	domainchain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	domainevm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	signingmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/signing"
	walletmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
)

func TestValidatorEIP55PublicVectorsAndCanonicalAddress(t *testing.T) {
	// Published EIP-55 specification vectors, independent of this validator.
	for _, input := range []string{
		"0x52908400098527886E0F7030069857D2E4169EE7",
		"0x8617E340B3D01FA5F11F306F4090FD50E238070D",
		"0xde709f2102306220921060314715629080e2fb77",
		"0x27b1fdb04752bbc536007a920d24acb045561c26",
		"0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
		"0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
		"0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB",
		"0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb",
		"0x0000000000000000000000000000000000000000",
	} {
		for _, text := range []string{input, strings.ToLower(input), "0x" + strings.ToUpper(input[2:])} {
			got, err := (evmadapter.Validator{}).ParseAddress(context.Background(), text)
			if normalized, _ := got.Hex(); err != nil || normalized != strings.ToLower(input) {
				t.Fatal("EIP55 vector rejected", input, err)
			}
		}
	}
}

func TestValidatorRejectsPaddingTruncationChecksumAndMalformedHex(t *testing.T) {
	for _, text := range []string{
		"", "0x1", strings.Repeat("a", 40), "0X" + strings.Repeat("a", 40),
		"0x" + strings.Repeat("a", 38), "0x" + strings.Repeat("a", 42),
		"0x" + strings.Repeat("g", 40), "0x" + strings.Repeat("a", 39) + "\x00",
		"0x5AAeb6053F3E94C9b9A09f33669435E7Ef1BeAed", " 0x" + strings.Repeat("a", 40),
		"0x" + strings.Repeat("a", 40) + "\n", "0x" + strings.Repeat("Ａ", 40),
	} {
		got, err := (evmadapter.Validator{}).ParseAddress(context.Background(), text)
		if err != domaincore.ErrInvalidArgument || got != (domainevm.Address{}) {
			t.Fatal("malformed address accepted")
		}
	}
}

func TestValidatorCapabilitiesAreActualPathSpecificAndIndependentFacts(t *testing.T) {
	validator := evmadapter.Validator{}
	caps := localhd.KeyCapabilities()
	if caps.Validate() != nil || caps.BackendID != walletmodel.LocalHDBackendID || caps.Signing.Algorithm != signingmodel.AlgorithmECDSASecp256k1 || caps.Signing.Curve != walletmodel.LocalHDCurve || caps.Signing != validator.Descriptor().Signing {
		t.Fatal("backend/profile format facts drifted")
	}
	request := domainchain.DerivationRequest{Scheme: domainevm.DerivationScheme, Path: "m/44'/60'/0'/0/0"}
	if validator.CheckKeyCompatibility(context.Background(), caps, request) != nil {
		t.Fatal("real LocalHD facts rejected")
	}
	for index, mutate := range []func(*domainchain.KeyCapabilities){
		func(c *domainchain.KeyCapabilities) { c.Signing.Algorithm = "eddsa/ed25519" },
		func(c *domainchain.KeyCapabilities) { c.Signing.Curve = "p256" },
		func(c *domainchain.KeyCapabilities) { c.Signing.PublicKeyEncoding = "sec1/uncompressed" },
		func(c *domainchain.KeyCapabilities) { c.Signing.SignatureEncoding = "der" },
		func(c *domainchain.KeyCapabilities) { c.Signing.MessageEncoding = "message/v1" },
		func(c *domainchain.KeyCapabilities) { c.DerivationScheme = "slip10/v1" },
		func(c *domainchain.KeyCapabilities) { c.DerivesHardened = false },
		func(c *domainchain.KeyCapabilities) { c.DerivesNonHardened = false },
		func(c *domainchain.KeyCapabilities) { c.BackendID = "" },
	} {
		bad := caps
		mutate(&bad)
		if validator.CheckKeyCompatibility(context.Background(), bad, request) != domaincore.ErrInvalidArgument {
			t.Fatal("wrong key format accepted", index)
		}
	}
	for _, path := range []string{"m", "m/01", "m/0h", "m/2147483648", "m//1", "m/1/", "m/1' "} {
		bad := request
		bad.Path = path
		if validator.CheckKeyCompatibility(context.Background(), caps, bad) == nil {
			t.Fatal("bad/signing-root path accepted", path)
		}
	}
	nonHardened := caps
	nonHardened.BackendID = "test/nonhardened/v1"
	nonHardened.DerivesHardened = false
	request.Path = "m/0/60/2147483647"
	if validator.CheckKeyCompatibility(context.Background(), nonHardened, request) != nil {
		t.Fatal("required support for unused hardened derivation")
	}
	hardenedOnly := caps
	hardenedOnly.DerivesNonHardened = false
	request.Path = "m/0'/60'"
	if validator.CheckKeyCompatibility(context.Background(), hardenedOnly, request) != nil {
		t.Fatal("required support for unused non-hardened derivation")
	}
	request.Scheme = "other/v1"
	if validator.CheckKeyCompatibility(context.Background(), caps, request) == nil {
		t.Fatal("wrong requested scheme accepted")
	}
}

func TestValidatorContextAndZeroIntentsFailClosed(t *testing.T) {
	v := evmadapter.Validator{}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	for _, ctx := range []context.Context{nil, cancelled} {
		want := error(domaincore.ErrInvalidArgument)
		if ctx != nil {
			want = context.Canceled
		}
		if value, err := v.ParseAddress(ctx, "0x"+strings.Repeat("0", 40)); err != want || value != (domainevm.Address{}) {
			t.Fatal("context released address")
		}
		if v.ValidateChain(ctx, domainchain.Ref{Namespace: domainevm.Namespace, Reference: "1"}) != want || v.CheckKeyCompatibility(ctx, localhd.KeyCapabilities(), domainchain.DerivationRequest{Scheme: domainevm.DerivationScheme, Path: "m/1"}) != want || v.ValidateNative(ctx, domainevm.EVMNativeTransferIntent{}) != want || v.ValidateERC20(ctx, domainevm.ERC20TransferIntent{}) != want || v.ValidateTrustedContractCall(ctx, domainevm.EVMTrustedContractCallIntent{}) != want {
			t.Fatal("context ignored")
		}
	}
	if v.ValidateNative(context.Background(), domainevm.EVMNativeTransferIntent{}) != domaincore.ErrInvalidArgument || v.ValidateERC20(context.Background(), domainevm.ERC20TransferIntent{}) != domaincore.ErrInvalidArgument || v.ValidateTrustedContractCall(context.Background(), domainevm.EVMTrustedContractCallIntent{}) != domaincore.ErrInvalidArgument {
		t.Fatal("zero intent accepted")
	}
	if v.ValidateChain(context.Background(), domainchain.Ref{Namespace: "other", Reference: "1"}) == nil {
		t.Fatal("wrong namespace accepted")
	}
}

func FuzzEVMAddressInput(f *testing.F) {
	for _, text := range []string{"0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed", "0x5AAeb6053F3E94C9b9A09f33669435E7Ef1BeAed", "0x1", "0x0000000000000000000000000000000000000000", ""} {
		f.Add(text)
	}
	f.Fuzz(func(t *testing.T, text string) {
		value, err := (evmadapter.Validator{}).ParseAddress(context.Background(), text)
		if err != nil {
			if value != (domainevm.Address{}) {
				t.Fatal("partial address")
			}
			return
		}
		if len(text) != 42 || text[:2] != "0x" {
			t.Fatal("wrong width/prefix accepted")
		}
		encoded, _ := value.Hex()
		if encoded != strings.ToLower(text) {
			t.Fatal("address changed")
		}
		// Independent fixed-width byte parsing, with no permissive SDK helper.
		bytes, e := hex.DecodeString(text[2:])
		owned, _ := value.Bytes20()
		if e != nil || string(bytes) != string(owned[:]) {
			t.Fatal("padding or truncation")
		}
		again, e := domainevm.ParseCanonicalAddress(encoded)
		if e != nil || again != value {
			t.Fatal("noncanonical output")
		}
	})
}
