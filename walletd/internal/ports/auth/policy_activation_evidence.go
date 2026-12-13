package auth

import (
	"context"
	policy "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/policy"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

// Historical public evidence only. A committed Owner operation does not assert
// that its manifest is still current, unexpired or sufficient for a transaction.
type PolicyActivationEvidenceVerifier interface {
	VerifyPolicyActivation(context.Context, storage.TxPorts, policy.ActivationRecord) error
}
