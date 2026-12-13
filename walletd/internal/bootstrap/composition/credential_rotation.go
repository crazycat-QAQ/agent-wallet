package composition

import "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/keyruntime"

// Use the same runtime as Unseal/Device/Wallet services, never an independent
// revocation cache. Owner signing and the first Agent enrollment stay external.
func NewCredentialRotations(runtime *keyruntime.KeyRuntime) (*keyruntime.CredentialRotations, error) {
	return keyruntime.NewCredentialRotationService(runtime)
}
