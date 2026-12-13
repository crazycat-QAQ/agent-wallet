package wallet

import (
	"crypto/sha256"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	storagemodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/storage"
	"time"
)

const LocalHDCurve = "secp256k1"

// Full root identity, deliberately not the four-byte BIP-32 fingerprint. These
// public values can derive public descendants, but do not prove authorization.
// The crypto adapter validates the actual curve point.
type LocalHDRootIdentity struct {
	Curve     string
	PublicKey [33]byte
	ChainCode [32]byte
}

func (r LocalHDRootIdentity) Validate() error {
	if r.Curve != LocalHDCurve || (r.PublicKey[0] != 2 && r.PublicKey[0] != 3) {
		return domaincore.ErrInvalidArgument
	}
	return nil
}

func (r LocalHDRootIdentity) Hash() ([32]byte, error) {
	if err := r.Validate(); err != nil {
		return [32]byte{}, err
	}
	h := sha256.New()
	h.Write([]byte("walletd/local-hd/root-identity/v1\x00secp256k1\x00"))
	h.Write(r.PublicKey[:])
	h.Write(r.ChainCode[:])
	var result [32]byte
	copy(result[:], h.Sum(nil))
	return result, nil
}

type LocalHDCreationKind string

const LocalHDGenerate LocalHDCreationKind = "generate"

const LocalHDImport LocalHDCreationKind = "import"

// Immutable public reservation. CreationID is walletCreationId and OperationID.
// Written before entropy generation. An incomplete reservation must never
// trigger automatic generation again after a crash or uncertain commit.
type LocalHDCreation struct {
	Binding    RootKeyBinding
	CreationID domaincore.OperationID
	Kind       LocalHDCreationKind
	CreatedAt  time.Time
}

func (r LocalHDCreation) Validate() error {
	if r.Binding.Validate() != nil || !r.CreationID.Valid() || (r.Kind != LocalHDGenerate && r.Kind != LocalHDImport) || !domaincore.ValidTime(r.CreatedAt) {
		return domaincore.ErrInvalidArgument
	}
	return nil
}

// Immutable ownership survives archival. No delete/reassign port exists.
type LocalHDRootRecord struct {
	Creation       LocalHDCreation
	BackendID      string
	Root           LocalHDRootIdentity
	Encoding       MnemonicFormat
	HasPassphrase  bool
	DataKeyVersion secretmodel.DataKeyVersion
}

func (r LocalHDRootRecord) Validate() error {
	if r.Creation.Validate() != nil || r.BackendID != LocalHDBackendID || r.Root.Validate() != nil || r.Encoding.Validate() != nil || !r.DataKeyVersion.Valid() {
		return domaincore.ErrInvalidArgument
	}
	return nil
}

func (r LocalHDRootRecord) Secret(t secretmodel.SecretType) (secretmodel.SecretKey, error) {
	if r.Validate() != nil || (t != secretmodel.SecretSeed && t != secretmodel.SecretMnemonic && t != secretmodel.SecretBIP39Passphrase) || t == secretmodel.SecretBIP39Passphrase && !r.HasPassphrase {
		return secretmodel.SecretKey{}, domaincore.ErrInvalidArgument
	}
	return secretmodel.SecretKey{Scope: secretmodel.SecretScope{Kind: secretmodel.ScopeWallet, InstanceID: r.Creation.Binding.Ref.InstanceID, WalletID: r.Creation.Binding.Ref.WalletID}, Type: t, LogicalKey: r.Creation.Binding.KeyRef}, nil
}

func (r LocalHDRootRecord) AAD(parent storagemodel.InstanceMetadata, t secretmodel.SecretType) (secretmodel.SecretAAD, error) {
	k, err := r.Secret(t)
	if err != nil {
		return secretmodel.SecretAAD{}, err
	}
	if parent.Validate() != nil || parent.ID != k.Scope.InstanceID || parent.NodeRole != domaincore.RoleLocal {
		return secretmodel.SecretAAD{}, domaincore.ErrScopeMismatch
	}
	return secretmodel.SecretAAD{Secret: k, Environment: parent.Environment, NodeRole: parent.NodeRole, KeyRef: r.Creation.Binding.KeyRef, DataKeyVersion: r.DataKeyVersion, EnvelopeVersion: secretmodel.EnvelopeV1}, nil
}

// An internal staging result, not backup readiness or permission to sign.
// Inspect returns only the reservation while work is incomplete.
type LocalHDCandidate struct {
	Creation       LocalHDCreation
	OperationState domaincore.OperationState
	Wallet         storagemodel.WalletMetadata
	Root           LocalHDRootRecord
}

// Internal input, not a transport DTO. Caller owns all SecretBytes. Owner
// authentication/replay consumption belongs to the future lifecycle handler.
type LocalHDCandidateRequest struct {
	InstanceID domaincore.InstanceID
	CreationID domaincore.OperationID
	Lease      secretmodel.InstanceUnlockLease
	Password   secretmodel.SecretBytes // Wallet unlock password, NOT BIP-39 passphrase.
}

func (r LocalHDCandidateRequest) Validate() error {
	if !r.InstanceID.Valid() || !r.CreationID.Valid() || r.Lease.Validate() != nil || r.Lease.InstanceID != r.InstanceID || r.Password.Len() == 0 || r.Password.Len() > secretmodel.MaxPasswordBytes {
		return domaincore.ErrInvalidArgument
	}
	return nil
}

const mnemonicSecretHeader = "walletd/local-hd/mnemonic/english/v1\x00" + BIP39NormalizationProfile + "\x00"

// Explicit secret codec, not generic JSON/text export. Original entropy and its
// fixed encoding/profile are encrypted together, without redundant words.
func EncodeLocalHDMnemonicSecret(f MnemonicFormat, entropy secretmodel.SecretBytes) (secretmodel.SecretBytes, error) {
	if f.Validate() != nil {
		return secretmodel.SecretBytes{}, domaincore.ErrInvalidArgument
	}
	var result secretmodel.SecretBytes
	err := entropy.Use(func(raw []byte) error {
		if len(raw) != 16 && len(raw) != 32 {
			return domaincore.ErrInvalidMnemonic
		}
		buf := make([]byte, len(mnemonicSecretHeader)+len(raw))
		defer clear(buf)
		copy(buf, mnemonicSecretHeader)
		copy(buf[len(mnemonicSecretHeader):], raw)
		var err error
		result, err = secretmodel.NewSecretBytes(buf)
		return err
	})
	if err != nil {
		result.Destroy()
		return secretmodel.SecretBytes{}, err
	}
	return result, nil
}

func DecodeLocalHDMnemonicSecret(secret secretmodel.SecretBytes) (MnemonicFormat, secretmodel.SecretBytes, error) {
	var entropy secretmodel.SecretBytes
	err := secret.Use(func(raw []byte) error {
		n := len(raw) - len(mnemonicSecretHeader)
		if (n != 16 && n != 32) || string(raw[:len(mnemonicSecretHeader)]) != mnemonicSecretHeader {
			return domaincore.ErrInvalidMnemonic
		}
		var err error
		entropy, err = secretmodel.NewSecretBytes(raw[len(mnemonicSecretHeader):])
		return err
	})
	if err != nil {
		entropy.Destroy()
		return MnemonicFormat{}, secretmodel.SecretBytes{}, err
	}
	return MnemonicFormat{Wordlist: BIP39EnglishWordlist, Version: BIP39EncodingV1}, entropy, nil
}
