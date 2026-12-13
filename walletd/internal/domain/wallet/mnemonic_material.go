package wallet

import (
	"fmt"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"log/slog"
)

// GeneratedMnemonicMaterial is transient, unbound new-wallet material, not a
// persisted wallet or an authorization capability. New wallets use 32 bytes of
// entropy, 24 English words and an empty BIP-39 passphrase. The caller owns all
// three independent secrets and must Destroy them after use. Value copies share
// each SecretBytes destruction state. No raw mnemonic/seed serialization exists.
type GeneratedMnemonicMaterial struct {
	Encoding MnemonicFormat
	Entropy  secretmodel.SecretBytes
	Mnemonic secretmodel.SecretBytes
	Seed     secretmodel.SecretBytes
}

func (m GeneratedMnemonicMaterial) Destroy() {
	m.Entropy.Destroy()
	m.Mnemonic.Destroy()
	m.Seed.Destroy()
}

func (GeneratedMnemonicMaterial) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("[REDACTED MNEMONIC MATERIAL]"))
}

func (GeneratedMnemonicMaterial) LogValue() slog.Value {
	return slog.StringValue("[REDACTED MNEMONIC MATERIAL]")
}

func (GeneratedMnemonicMaterial) MarshalJSON() ([]byte, error) {
	return nil, domaincore.ErrSecretEncoding
}

func (GeneratedMnemonicMaterial) MarshalText() ([]byte, error) {
	return nil, domaincore.ErrSecretEncoding
}

func (GeneratedMnemonicMaterial) MarshalBinary() ([]byte, error) {
	return nil, domaincore.ErrSecretEncoding
}

func (GeneratedMnemonicMaterial) GobEncode() ([]byte, error) {
	return nil, domaincore.ErrSecretEncoding
}
