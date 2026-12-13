package wallet

import (
	"context"
	"fmt"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	storagemodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/storage"
	walletmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"log/slog"
)

// CreationRuntime is owned by this consumer. Keyruntime implements it without
// exporting its cache, raw IDK/WDK, protector registry, or private borrow types.
// The same provider supplies storage and validates the original server lease.
type CreationRuntime interface {
	storageports.UnitOfWork
	BeginCreation(context.Context, walletmodel.LocalHDCandidateRequest) (CreationSession, error)
}

type EncryptedMaterial struct {
	AAD      secretmodel.SecretAAD
	Envelope secretmodel.EncryptedSecretEnvelope
}

// A session tracks creation until caller-owned plaintext has been destroyed.
// Close revokes immediately and drains an active encryption before releasing
// the runtime borrow. Inputs remain caller-owned; outputs are ciphertext only.
type CreationSession interface {
	fmt.Formatter
	slog.LogValuer
	MarshalJSON() ([]byte, error)
	MarshalText() ([]byte, error)
	MarshalBinary() ([]byte, error)
	GobEncode() ([]byte, error)
	Context() context.Context
	Parent() storagemodel.InstanceMetadata
	NewID() (string, error)
	Check(storageports.TxPorts) error
	CheckActive() error
	Encrypt(walletmodel.LocalHDRootRecord, walletmodel.ImportedMnemonicMaterial) (secretmodel.WalletKeyEnvelope, []EncryptedMaterial, error)
	AuthenticateExisting(walletmodel.LocalHDCandidate) error
	Close()
}
