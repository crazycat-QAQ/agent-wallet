package protocol

import (
	"context"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	policymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/policy"
)

// Separate typed schemas preserve all frozen identity and transaction formats.
type PolicyManifestCodec interface {
	EncodeManifest(policymodel.Manifest) ([]byte, error)
	DecodeManifest([]byte) (policymodel.Manifest, error)
	HashManifest(policymodel.Manifest) (policymodel.ManifestHash, error)
	HashRules(policymodel.Rules) (policymodel.RulesHash, error)
	EncodeSignedManifest(policymodel.SignedManifest) ([]byte, error)
	DecodeSignedManifest([]byte) (policymodel.SignedManifest, error)
}

// Public verification only. Owner private keys remain on the independent client.
// The Owner key comes from trusted state; the embedded Agent key is a proposed
// binding, not the authority for the signature. This does not enroll that Agent.
type PolicyManifestSignatures interface {
	VerifyPolicyManifest(context.Context, identitymodel.IdentityPublicKey, policymodel.SignedManifest) error
}
