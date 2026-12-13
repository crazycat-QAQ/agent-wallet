package composition

import (
	"testing"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/envelopecipher"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	cryptoports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/crypto"
)

func TestFixedEnvelopeCipherFactory(t *testing.T) {
	var factory func() envelopecipher.XChaCha20Poly1305 = newEnvelopeCipher
	var c cryptoports.EnvelopeCipher = factory()
	_, err := c.Encrypt(nil, secretmodel.SecretBytes{}, secretmodel.SecretAAD{}, nil)
	if err != domaincore.ErrInvalidArgument {
		t.Fatal("cipher factory contract changed")
	}
}
