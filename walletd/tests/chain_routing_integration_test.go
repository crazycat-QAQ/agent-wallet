package tests

import (
	"context"
	"testing"

	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/chain/evm"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/localhd"
	chainapp "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/chain"
	chain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
)

// A public-profile test double only: no address/transaction codec, crypto,
// production registration, private material or enabled non-EVM capability.
type opaqueChainProfile struct{ descriptor chain.Descriptor }

func (p opaqueChainProfile) Descriptor() chain.Descriptor { return p.descriptor }
func (p opaqueChainProfile) ValidateChain(ctx context.Context, ref chain.Ref) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	if ref.Validate() != nil || ref.Namespace != p.descriptor.Namespace {
		return core.ErrInvalidArgument
	}
	return nil
}
func (p opaqueChainProfile) CheckKeyCompatibility(ctx context.Context, caps chain.KeyCapabilities, request chain.DerivationRequest) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	if caps.Validate() != nil || request.Validate() != nil || caps.Signing != p.descriptor.Signing || caps.DerivationScheme != p.descriptor.DerivationScheme || request.Scheme != p.descriptor.DerivationScheme || request.Path != "account/A" {
		return core.ErrInvalidArgument
	}
	return nil
}
func testOpaqueProfile() opaqueChainProfile {
	return opaqueChainProfile{chain.Descriptor{Ref: chain.ProfileRef{ID: "test/opaque/v1", RulesVersion: 1}, Namespace: "test-opaque", Signing: chain.SigningProfile{Algorithm: "eddsa/ed25519", Curve: "ed25519", PublicKeyEncoding: "raw/32", SignatureEncoding: "raw/64", MessageEncoding: "raw/message"}, DerivationScheme: "test/opaque/v1"}}
}
func TestChainRoutingKeepsSameReferencesAndDifferentAlgorithmRulesSeparate(t *testing.T) {
	ctx := context.Background()
	other := testOpaqueProfile()
	c, e := chainapp.NewCatalog(evm.Validator{}, other)
	if e != nil {
		t.Fatal(e)
	}
	evmSelection := chain.Selection{Chain: chain.Ref{Namespace: model.Namespace, Reference: "1"}, Profile: model.Descriptor().Ref}
	opaqueSelection := chain.Selection{Chain: chain.Ref{Namespace: other.descriptor.Namespace, Reference: "1"}, Profile: other.descriptor.Ref}
	evmProfile, e := c.Resolve(ctx, evmSelection)
	if e != nil {
		t.Fatal(e)
	}
	opaqueProfile, e := c.Resolve(ctx, opaqueSelection)
	if e != nil {
		t.Fatal(e)
	}
	local := localhd.KeyCapabilities()
	opaqueCaps := chain.KeyCapabilities{BackendID: "test/backend/v1", Signing: other.descriptor.Signing, DerivationScheme: other.descriptor.DerivationScheme, DerivesNonHardened: true}
	evmPath := chain.DerivationRequest{Scheme: model.DerivationScheme, Path: "m/44'/60'/0'/0/0"}
	opaquePath := chain.DerivationRequest{Scheme: other.descriptor.DerivationScheme, Path: "account/A"}
	if evmProfile.CheckKeyCompatibility(ctx, local, evmPath) != nil || opaqueProfile.CheckKeyCompatibility(ctx, opaqueCaps, opaquePath) != nil {
		t.Fatal("separate profile contracts failed")
	}
	if evmProfile.CheckKeyCompatibility(ctx, opaqueCaps, opaquePath) == nil || opaqueProfile.CheckKeyCompatibility(ctx, local, evmPath) == nil {
		t.Fatal("cross-algorithm/derivation compatibility accepted")
	}
	// No generic numeric Chain ID/BIP-32 rule is imposed on the second profile.
	opaqueSelection.Chain.Reference = "Genesis_A"
	if p, e := c.Resolve(ctx, opaqueSelection); e != nil || p.Descriptor() != other.descriptor {
		t.Fatal("EVM assumptions leaked into common routing", e)
	}
	for _, selected := range []chain.Selection{
		{Chain: opaqueSelection.Chain, Profile: model.Descriptor().Ref},
		{Chain: evmSelection.Chain, Profile: other.descriptor.Ref},
		{Chain: evmSelection.Chain, Profile: chain.ProfileRef{ID: model.ProfileID, RulesVersion: 2}},
		{Chain: opaqueSelection.Chain, Profile: chain.ProfileRef{ID: other.descriptor.Ref.ID, RulesVersion: 2}},
	} {
		if p, e := c.Resolve(ctx, selected); p != nil || e != core.ErrNotFound {
			t.Fatal("route guessed a namespace/version fallback", e)
		}
	}
	// A common routing result never makes non-EVM scope valid EVM input.
	if model.ValidateSelection(opaqueSelection) == nil {
		t.Fatal("opaque profile silently became an EVM transaction profile")
	}
}
