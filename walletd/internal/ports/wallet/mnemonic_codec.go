package wallet

import (
	"context"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	walletmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
)

// MnemonicCodec is a low-level internal cryptographic boundary, not an Agent
// API or Owner display channel. Implementations use the fixed English BIP-39
// format. Plaintext never crosses this port as string/[]byte or vendor objects.
//
// Inputs are synchronous caller-owned borrows: do not destroy/retain them or
// return aliases. Success returns independent SecretBytes owned by the caller;
// every failure returns an empty result and a stable, input-free error. A nil
// or cancelled Context fails closed. This port does not register a public import/display API.
type MnemonicCodec interface {
	Format() walletmodel.MnemonicFormat
	// EncodeEntropy accepts 16/32 bytes for the approved 12/24-word formats.
	// New wallets still get 32 bytes from EntropySource, not from this codec.
	EncodeEntropy(context.Context, secretmodel.SecretBytes) (secretmodel.SecretBytes, error)
	// DecodeMnemonic validates 12/24 English words and checksum, returning
	// original entropy with leading zeros intact, not packed ENT+CS or a seed.
	// NFKD and mnemonic delimiter cleanup precede checks; passphrase whitespace
	// is never cleaned. Encoding v1 uses the bounded stable normalization profile.
	DecodeMnemonic(context.Context, secretmodel.SecretBytes) (secretmodel.SecretBytes, error)
	// DeriveSeed checks the mnemonic and applies BIP-39 NFKD before PBKDF2.
	// Only nil passphrase means empty. A non-nil zero/destroyed SecretBytes
	// is an error, never silently converted to the empty-passphrase wallet.
	// Passphrase whitespace must not be trimmed/folded. Output is 64 bytes.
	DeriveSeed(context.Context, secretmodel.SecretBytes, *secretmodel.SecretBytes) (secretmodel.SecretBytes, error)
}
