package wallet

import (
	"fmt"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"log/slog"
)

// ImportedMnemonicMaterial is transient canonical import material, not a Wallet
// or authorization grant. All non-public values are independent caller-owned
// secrets. Passphrase is nil only for an explicitly absent passphrase; otherwise
// it preserves the NFKD value including leading/trailing/repeated whitespace.
// Copies share each SecretBytes destruction state. Never persist this object;
// later wallet creation encrypts each purpose separately.
type ImportedMnemonicMaterial struct {
	Encoding   MnemonicFormat
	Entropy    secretmodel.SecretBytes
	Mnemonic   secretmodel.SecretBytes
	Seed       secretmodel.SecretBytes
	Passphrase *secretmodel.SecretBytes
}

func (m ImportedMnemonicMaterial) Destroy() {
	m.Entropy.Destroy()
	m.Mnemonic.Destroy()
	m.Seed.Destroy()
	if m.Passphrase != nil {
		m.Passphrase.Destroy()
	}
}

func (ImportedMnemonicMaterial) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("[REDACTED MNEMONIC MATERIAL]"))
}

func (ImportedMnemonicMaterial) LogValue() slog.Value {
	return slog.StringValue("[REDACTED MNEMONIC MATERIAL]")
}

func (ImportedMnemonicMaterial) MarshalJSON() ([]byte, error) {
	return nil, domaincore.ErrSecretEncoding
}

func (ImportedMnemonicMaterial) MarshalText() ([]byte, error) {
	return nil, domaincore.ErrSecretEncoding
}

func (ImportedMnemonicMaterial) MarshalBinary() ([]byte, error) {
	return nil, domaincore.ErrSecretEncoding
}

func (ImportedMnemonicMaterial) GobEncode() ([]byte, error) { return nil, domaincore.ErrSecretEncoding }
