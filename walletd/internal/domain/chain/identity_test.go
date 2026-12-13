package chain

import (
	"strings"
	"testing"
)

func TestChainRefIsNamespaceScopedAndNotEVMCoupled(t *testing.T) {
	for _, ref := range []Ref{{"eip155", "1"}, {"example", "Genesis_A-z.42"}, {"example", "0"}, {"abc", strings.Repeat("a", MaxReferenceBytes)}} {
		if err := ref.Validate(); err != nil {
			t.Fatalf("valid ref: %v", err)
		}
	}
	for _, ref := range []Ref{{}, {"ab", "1"}, {"1abc", "1"}, {"Eip155", "1"}, {"a/b", "1"}, {"eip155", ""}, {"eip155", "../x"}, {"eip155", "a:b"}, {"eip155", "a b"}, {"eip155", "中"}, {"eip155", strings.Repeat("1", MaxReferenceBytes+1)}} {
		if ref.Validate() == nil {
			t.Fatal("invalid ref accepted", ref)
		}
	}
	if (Ref{"example", "Abc"}) == (Ref{"example", "abc"}) {
		t.Fatal("opaque reference was folded")
	}
	if (Ref{"example", "1"}) == (Ref{"eip155", "1"}) {
		t.Fatal("namespace lost")
	}
}

func TestProtocolIDAndProfileVersionBounds(t *testing.T) {
	for _, id := range []string{"evm/eip1559/v1", "ecdsa/secp256k1", "sec1/compressed", "a-b/c.d", strings.Repeat("a", MaxProtocolIDBytes)} {
		if !ValidProtocolID(id) || (ProfileRef{ID: id, RulesVersion: 1}).Validate() != nil {
			t.Fatal("valid ID rejected", id)
		}
	}
	for _, id := range []string{"", "/a", "a/", "a//b", "a/../b", "a/./b", "a.", "-a", "a-/b", "a/-b", "a..b", "A", "https://example", "a\x00b", strings.Repeat("a", MaxProtocolIDBytes+1)} {
		if ValidProtocolID(id) {
			t.Fatal("invalid ID accepted", id)
		}
	}
	if (ProfileRef{ID: "evm/v1"}).Validate() == nil {
		t.Fatal("zero version accepted")
	}
}

func TestGenericCapabilitiesDoNotRequireSecpOrBIP32(t *testing.T) {
	p := SigningProfile{Algorithm: "eddsa/ed25519", Curve: "ed25519", PublicKeyEncoding: "raw32", SignatureEncoding: "raw64", MessageEncoding: "message/v1"}
	c := KeyCapabilities{BackendID: "test/ed/v1", Signing: p, DerivationScheme: "none"}
	if c.Validate() != nil {
		t.Fatal("generic capability was coupled to EVM")
	}
	c.DerivesHardened = true
	if c.Validate() == nil {
		t.Fatal("none scheme advertised derivation")
	}
	c.DerivationScheme = "test/derivation/v1"
	if c.Validate() != nil {
		t.Fatal("generic derivation rejected")
	}
	c.DerivesHardened = false
	if c.Validate() == nil {
		t.Fatal("empty derivation capability accepted")
	}
	c.Signing.Curve = ""
	if c.Validate() == nil {
		t.Fatal("missing signing format accepted")
	}
	for _, request := range []DerivationRequest{{}, {Scheme: "test/v1", Path: "a b"}, {Scheme: "test/v1", Path: strings.Repeat("a", MaxKeyPathBytes+1)}} {
		if request.Validate() == nil {
			t.Fatal("bad path envelope accepted")
		}
	}
	if (DerivationRequest{Scheme: "test/v1", Path: "opaque-path:123"}).Validate() != nil {
		t.Fatal("common layer parsed a chain-specific path")
	}
}
