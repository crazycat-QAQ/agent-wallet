package crypto

import (
	"context"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
)

// EnvelopeCipher authenticates full canonical AAD, not only its stored hash.
// Encrypt generates its own nonce; neither raw data keys nor caller-chosen
// nonces/algorithms are accepted. Decrypt returns plaintext only after successful
// authentication. Every failure returns zero output. Unknown formats fail closed.
//
// Caller owns the plaintext and handle; the cipher destroys only its derived
// key and temporary buffers. Caller must Destroy returned plaintext and must
// not mutate input envelope slices during a call. Context is checked around
// synchronous crypto work; no background goroutine or hard interruption exists.
// Handle authorization/revocation at Derive is the future KeyService's job.
type EnvelopeCipher interface {
	Encrypt(context.Context, secretmodel.SecretBytes, secretmodel.SecretAAD, secretmodel.DataKeyHandle) (secretmodel.EncryptedSecretEnvelope, error)
	Decrypt(context.Context, secretmodel.EncryptedSecretEnvelope, secretmodel.SecretAAD, secretmodel.DataKeyHandle) (secretmodel.SecretBytes, error)
}
