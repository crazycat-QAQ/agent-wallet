// Package entropy supplies the fixed production cryptographic random source.
package entropy

import (
	"crypto/rand"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	cryptoports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/crypto"
)

// System is stateless and safe for concurrent reads into distinct buffers.
// Its zero value is ready for use. There are deliberately no exported fields,
// reader/seed options or injectable constructor in the production API.
type System struct{}

var _ cryptoports.EntropySource = System{}

func (System) Read(p []byte) (int, error) { return readExact(p, rand.Read) }

// The private call seam exercises exceptional results without replacing global
// crypto/rand state. Production has exactly one caller, fixed to rand.Read.
// It does not retry partial results or swallow panics. Go 1.26 rand.Read itself
// fills the request or terminates; returned failures here are defensive checks.
func readExact(p []byte, read func([]byte) (int, error)) (int, error) {
	succeeded := false
	defer func() {
		if !succeeded {
			clear(p)
		}
	}()
	if len(p) > secretmodel.MaxSecretBytes {
		return 0, domaincore.ErrInvalidArgument
	}
	if len(p) == 0 {
		succeeded = true
		return 0, nil
	}
	if read == nil {
		return 0, domaincore.ErrEntropyFailure
	}
	n, err := read(p)
	if err != nil || n != len(p) {
		return 0, domaincore.ErrEntropyFailure
	}
	succeeded = true
	return n, nil
}
