package keyruntime

import (
	"context"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	cryptoports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/crypto"
)

// Owns and clears the entropy scratch buffer on every exit, including panic.
// The returned data key is separately owned by the caller and must be destroyed.
func generateDataKey(ctx context.Context, source cryptoports.EntropySource) (secretmodel.SecretBytes, error) {
	raw := make([]byte, secretmodel.DataKeyBytes)
	defer clear(raw)
	n, err := source.Read(raw)
	if err != nil || n != len(raw) {
		return secretmodel.SecretBytes{}, domaincore.ErrEntropyFailure
	}
	if err = ctx.Err(); err != nil {
		return secretmodel.SecretBytes{}, err
	}
	return secretmodel.NewSecretBytes(raw)
}
