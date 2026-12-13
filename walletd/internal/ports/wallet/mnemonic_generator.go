package wallet

import (
	"context"
	walletmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
)

// MnemonicGenerator creates new local HD material for trusted wallet creation.
// It is not an Owner display, import, persistence or Agent API. Production uses
// the fixed OS entropy source, English v1 and an empty BIP-39 passphrase; callers
// cannot choose entropy, RNG or wordlist. Results are independently caller-owned
// SecretBytes. Every returned failure has a zero result and input-free error.
// Full MnemonicCodec/import is a separate capability.
type MnemonicGenerator interface {
	Generate(context.Context) (walletmodel.GeneratedMnemonicMaterial, error)
}
