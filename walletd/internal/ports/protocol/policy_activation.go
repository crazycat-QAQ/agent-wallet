package protocol

import (
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	policy "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/policy"
)

type PolicyActivationCodec interface {
	EncodePolicyActivationBody(policy.ActivationBody) ([]byte, error)
	HashPolicyActivationBody(policy.ActivationBody) (identity.MessageDigest, error)
	EncodePolicyActivationResolution(policy.ActivationResolutionBody) ([]byte, error)
	HashPolicyActivationResolution(policy.ActivationResolutionBody) (identity.MessageDigest, error)
}
