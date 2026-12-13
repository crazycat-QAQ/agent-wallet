package wallet

import (
	"fmt"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"log/slog"
)

const BIP39SeedBytes = 64

const BIP39NewWalletEntropyBytes = 32

const BIP39EnglishWordlist = "english"

const BIP39EncodingV1 uint32 = 1

const LocalHDBackendID = "local-hd/secp256k1/v1"

const MaxMnemonicInputBytes = 4096

const MaxBIP39PassphraseBytes = 4096

const BIP39NormalizationProfile = "nfkd-15-17-stable/v1"

// MnemonicFormat is public encoding metadata, never the words or passphrase.
// This is not a database/protocol version or a caller-selected wordlist switch.
type MnemonicFormat struct {
	Wordlist string
	Version  uint32
}

func (f MnemonicFormat) Validate() error {
	if f.Wordlist != BIP39EnglishWordlist || f.Version != BIP39EncodingV1 {
		return domaincore.ErrInvalidArgument
	}
	return nil
}

// RootKeyBinding describes identity only. It is not an unlock lease, a current
// permission check, a root-key fingerprint, or proof that a key exists.
type RootKeyBinding struct {
	Ref    domaincore.WalletRef
	KeyRef string
}

func (b RootKeyBinding) Validate() error {
	if b.Ref.Validate() != nil || !domaincore.ValidToken(b.KeyRef, domaincore.MaxIdentifierBytes) {
		return domaincore.ErrInvalidArgument
	}
	return nil
}

type ChildKeyBinding struct {
	Root RootKeyBinding
	Path DerivationPath // Complete absolute path, never relative to a caller root.
}

func (b ChildKeyBinding) Validate() error {
	if b.Root.Validate() != nil || b.Path.Validate() != nil || b.Path.IsRoot() {
		return domaincore.ErrInvalidArgument
	}
	return nil
}

// hdKeyHandleSafety is the lifecycle/encoding contract for adapter-owned
// implementations. Destroy revokes all copies of this borrow immediately and
// prevents late results; Cleared closes only after active work drains and owned
// buffers are cleared. Revocation/expiry/Wallet Lock must trigger the same path.
// This promises neither cancellation of arbitrary library code nor erasure of
// all library/GC/stack/OS copies. Concrete SDK objects stay inside the adapter.
type hdKeyHandleSafety interface {
	Destroy()
	Cleared() <-chan struct{}
	fmt.Formatter
	slog.LogValuer
	MarshalJSON() ([]byte, error)
	MarshalText() ([]byte, error)
	MarshalBinary() ([]byte, error)
	GobEncode() ([]byte, error)
}

// RootKeyHandle is an internal opaque capability, not an exportable BIP-32 key.
// KeyBackend adapters access only their own concrete handles after all
// lease/binding checks. Business code has no raw Use/Bytes/SignHash operation.
type RootKeyHandle interface {
	hdKeyHandleSafety
	RootBinding() RootKeyBinding
}

// A distinct binding method prevents accidental interchange of the two Go
// interfaces. Root destruction must not be bypassed by copying a handle value;
// child issuance/lifetime enforcement belongs to the derivation adapter.
type ChildKeyHandle interface {
	hdKeyHandleSafety
	ChildBinding() ChildKeyBinding
}
