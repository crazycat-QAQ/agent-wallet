package wallet

import (
	"context"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	walletmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
)

// Fixed v1 supports independent high-entropy raw 32-byte Recovery Keys, NOT a
// password interpreted as a key. No online WDK/IDK or Owner signing key is used.
// Inputs remain caller-owned. Open transfers transient secret ownership; it
// authenticates/decodes but does not replace semantic Verify in the use case.
// Open returns Seed/Entropy/Passphrase; Mnemonic stays empty and Verify rebuilds
// words from entropy rather than storing redundant plaintext words in the package.
type SeedRecoveryPackageCodec interface {
	GenerateKey(context.Context) (secretmodel.SecretBytes, error)
	Seal(context.Context, walletmodel.LocalHDBackupIdentity, walletmodel.ImportedMnemonicMaterial, secretmodel.SecretBytes) (walletmodel.LocalHDRecoveryPackage, error)
	Inspect(context.Context, walletmodel.LocalHDRecoveryPackage) (walletmodel.LocalHDBackupMetadata, error)
	Open(context.Context, walletmodel.LocalHDRecoveryPackage, walletmodel.LocalHDBackupIdentity, secretmodel.SecretBytes) (walletmodel.ImportedMnemonicMaterial, error)
}

// Internal Owner workflow capability; not an Agent API. Restore PREPARES fresh
// WDK-protected ciphertext only, and does not write/activate a wallet or ledger.
type LocalHDBackupService interface {
	Create(context.Context, walletmodel.LocalHDBackupRequest, secretmodel.SecretBytes) (walletmodel.LocalHDRecoveryPackage, error)
	Verify(context.Context, walletmodel.LocalHDRecoveryPackage, walletmodel.LocalHDBackupIdentity, secretmodel.SecretBytes) (walletmodel.LocalHDBackupMetadata, error)
	Restore(context.Context, walletmodel.LocalHDRestoreRequest, walletmodel.LocalHDRecoveryPackage, secretmodel.SecretBytes) (walletmodel.LocalHDRestoreCandidate, error)
}
