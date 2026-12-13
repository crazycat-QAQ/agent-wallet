package secret

import (
	"bytes"
	"fmt"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	storagemodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/storage"
	"log/slog"
)

type CipherAlgorithm string

const CipherXChaCha20Poly1305 CipherAlgorithm = "xchacha20-poly1305"

const EnvelopeNonceBytes = 24

const EnvelopeTagBytes = 16

const PasswordSaltBytes = 16

const MaxKDFParameterBytes = 1024

const ProtectorPassword = "password"

// Only ciphertext crosses a blob store boundary. Exported ciphertext fields
// permit explicit future storage codecs; formatting and structured logging
// redact them. Generic JSON is blocked even when nested in a log container.
// Validate checks shape only, never authenticity or successful encryption.
type EncryptedSecretEnvelope struct {
	EnvelopeVersion EnvelopeVersion
	CipherAlgorithm CipherAlgorithm
	DataKeyVersion  DataKeyVersion
	Purpose         SecretPurpose
	Nonce           []byte
	Ciphertext      []byte
	AADHash         [32]byte
}

func (e EncryptedSecretEnvelope) Validate() error {
	if e.EnvelopeVersion != EnvelopeV1 || e.CipherAlgorithm != CipherXChaCha20Poly1305 {
		return domaincore.ErrUnsupportedEnvelope
	}
	if !e.DataKeyVersion.Valid() || !e.Purpose.Valid() || len(e.Nonce) != EnvelopeNonceBytes || len(e.Ciphertext) <= EnvelopeTagBytes || len(e.Ciphertext) > MaxSecretBytes+EnvelopeTagBytes || e.AADHash == [32]byte{} {
		return domaincore.ErrInvalidEnvelope
	}
	return nil
}

func (e EncryptedSecretEnvelope) Clone() EncryptedSecretEnvelope {
	e.Nonce = bytes.Clone(e.Nonce)
	e.Ciphertext = bytes.Clone(e.Ciphertext)
	return e
}

// Password KDF parameters use the bounded Argon2id v1 encoding. No password or
// plaintext data key is present. No non-password protector is enabled yet.
type WrappedKeyMaterial struct {
	EnvelopeVersion EnvelopeVersion
	ProtectorID     string
	ProtectorKeyID  string
	WrapAlgorithm   CipherAlgorithm
	KDF             string
	KDFParameters   []byte
	Salt            []byte
	Nonce           []byte
	Ciphertext      []byte
	ContextHash     [32]byte
}

func (w WrappedKeyMaterial) Validate() error {
	if w.EnvelopeVersion != EnvelopeV1 || w.ProtectorID != ProtectorPassword || w.WrapAlgorithm != CipherXChaCha20Poly1305 || w.KDF != "argon2id" {
		return domaincore.ErrUnsupportedEnvelope
	}
	if w.ProtectorKeyID != "" || len(w.KDFParameters) == 0 || len(w.KDFParameters) > MaxKDFParameterBytes || len(w.Salt) != PasswordSaltBytes || len(w.Nonce) != EnvelopeNonceBytes || len(w.Ciphertext) != DataKeyBytes+EnvelopeTagBytes || w.ContextHash == [32]byte{} {
		return domaincore.ErrInvalidEnvelope
	}
	_, err := ParseArgon2idParameters(w.KDFParameters)
	return err
}

func (w WrappedKeyMaterial) Clone() WrappedKeyMaterial {
	w.KDFParameters = bytes.Clone(w.KDFParameters)
	w.Salt = bytes.Clone(w.Salt)
	w.Nonce = bytes.Clone(w.Nonce)
	w.Ciphertext = bytes.Clone(w.Ciphertext)
	return w
}

type InstanceKeyEnvelope struct {
	InstanceID     domaincore.InstanceID
	DataKeyVersion DataKeyVersion
	WrappedIDK     WrappedKeyMaterial
}

func (e InstanceKeyEnvelope) Validate() error {
	if !e.InstanceID.Valid() || !e.DataKeyVersion.Valid() {
		return domaincore.ErrInvalidEnvelope
	}
	return e.WrappedIDK.Validate()
}

func (e InstanceKeyEnvelope) Clone() InstanceKeyEnvelope {
	e.WrappedIDK = e.WrappedIDK.Clone()
	return e
}

type WalletKeyEnvelope struct {
	Ref            domaincore.WalletRef
	DataKeyVersion DataKeyVersion
	WrappedWDK     WrappedKeyMaterial
}

func (e WalletKeyEnvelope) Validate() error {
	if e.Ref.Validate() != nil || !e.DataKeyVersion.Valid() {
		return domaincore.ErrInvalidEnvelope
	}
	return e.WrappedWDK.Validate()
}

func (e WalletKeyEnvelope) Clone() WalletKeyEnvelope { e.WrappedWDK = e.WrappedWDK.Clone(); return e }

// ValidateContext checks stored public binding metadata, not AEAD authenticity.
// Shared by metadata inspection and the runtime that actually unwraps the key.
func (e WalletKeyEnvelope) ValidateContext(parent storagemodel.InstanceMetadata) error {
	if e.Ref.InstanceID != parent.ID || e.Validate() != nil {
		return domaincore.ErrStorageFailure
	}
	encoded, err := BuildWalletKeyWrapContext(KeyWrapContext{Scope: SecretScope{Kind: ScopeWallet, InstanceID: e.Ref.InstanceID, WalletID: e.Ref.WalletID}, Environment: parent.Environment, NodeRole: parent.NodeRole, DataKeyVersion: e.DataKeyVersion, ProtectorID: e.WrappedWDK.ProtectorID})
	if err != nil {
		return domaincore.ErrStorageFailure
	}
	hash, err := encoded.Hash()
	if err != nil || hash != e.WrappedWDK.ContextHash {
		return domaincore.ErrStorageFailure
	}
	return nil
}

const redactedEnvelope = "[REDACTED ENVELOPE]"

func (EncryptedSecretEnvelope) MarshalJSON() ([]byte, error) {
	return nil, domaincore.ErrSecretEncoding
}

func (WrappedKeyMaterial) MarshalJSON() ([]byte, error) { return nil, domaincore.ErrSecretEncoding }

func (InstanceKeyEnvelope) MarshalJSON() ([]byte, error) { return nil, domaincore.ErrSecretEncoding }

func (WalletKeyEnvelope) MarshalJSON() ([]byte, error) { return nil, domaincore.ErrSecretEncoding }

func (EncryptedSecretEnvelope) Format(s fmt.State, _ rune) { _, _ = s.Write([]byte(redactedEnvelope)) }

func (WrappedKeyMaterial) Format(s fmt.State, _ rune) { _, _ = s.Write([]byte(redactedEnvelope)) }

func (InstanceKeyEnvelope) Format(s fmt.State, _ rune) { _, _ = s.Write([]byte(redactedEnvelope)) }

func (WalletKeyEnvelope) Format(s fmt.State, _ rune) { _, _ = s.Write([]byte(redactedEnvelope)) }

func (EncryptedSecretEnvelope) LogValue() slog.Value { return slog.StringValue(redactedEnvelope) }

func (WrappedKeyMaterial) LogValue() slog.Value { return slog.StringValue(redactedEnvelope) }

func (InstanceKeyEnvelope) LogValue() slog.Value { return slog.StringValue(redactedEnvelope) }

func (WalletKeyEnvelope) LogValue() slog.Value { return slog.StringValue(redactedEnvelope) }
