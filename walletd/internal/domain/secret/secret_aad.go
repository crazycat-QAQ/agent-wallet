package secret

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"log/slog"
)

// AAD encoding v1 uses a fixed domain prefix, length-prefixed ASCII strings and
// fixed-width big-endian integers. Field order is part of the versioned format.
// It is distinct from the Canonical CBOR protocol for signed API messages.
const instanceSecretAADDomain = "walletd/secret-aad/instance/v1\x00"

// AAD encoding v1 uses a fixed domain prefix, length-prefixed ASCII strings and
// fixed-width big-endian integers. Field order is part of the versioned format.
// It is distinct from the Canonical CBOR protocol for signed API messages.
const walletSecretAADDomain = "walletd/secret-aad/wallet/v1\x00"

// AAD encoding v1 uses a fixed domain prefix, length-prefixed ASCII strings and
// fixed-width big-endian integers. Field order is part of the versioned format.
// It is distinct from the Canonical CBOR protocol for signed API messages.
const instanceKeyWrapDomain = "walletd/key-wrap/instance/v1\x00"

// AAD encoding v1 uses a fixed domain prefix, length-prefixed ASCII strings and
// fixed-width big-endian integers. Field order is part of the versioned format.
// It is distinct from the Canonical CBOR protocol for signed API messages.
const walletKeyWrapDomain = "walletd/key-wrap/wallet/v1\x00"

// EncodedSecretAAD can only be created by the scoped builders. Bytes returns
// a detached copy for the cipher; Hash is a stored binding fingerprint, NOT an
// authenticity check. The cipher must authenticate the full bytes with AEAD.
type EncodedSecretAAD struct{ data string }

// EncodedKeyWrapContext is deliberately a separate type and encoding domain.
// Its digest becomes ContextHash; it cannot substitute for secret AAD.
type EncodedKeyWrapContext struct{ data string }

func BuildInstanceSecretAAD(a SecretAAD) (EncodedSecretAAD, error) {
	if err := a.Validate(); err != nil {
		return EncodedSecretAAD{}, err
	}
	if a.Secret.Scope.Kind != ScopeInstance {
		return EncodedSecretAAD{}, domaincore.ErrScopeMismatch
	}
	b := []byte(instanceSecretAADDomain)
	b = appendAADText(b, a.Environment, string(a.Secret.Scope.InstanceID), string(a.NodeRole), string(a.Secret.Type), a.Secret.LogicalKey, string(a.Secret.Type.Purpose()))
	b = binary.BigEndian.AppendUint64(b, uint64(a.DataKeyVersion))
	b = binary.BigEndian.AppendUint32(b, uint32(a.EnvelopeVersion))
	return EncodedSecretAAD{data: string(b)}, nil
}

func BuildWalletSecretAAD(a SecretAAD) (EncodedSecretAAD, error) {
	if err := a.Validate(); err != nil {
		return EncodedSecretAAD{}, err
	}
	if a.Secret.Scope.Kind != ScopeWallet {
		return EncodedSecretAAD{}, domaincore.ErrScopeMismatch
	}
	b := []byte(walletSecretAADDomain)
	b = appendAADText(b, a.Environment, string(a.Secret.Scope.InstanceID), string(a.Secret.Scope.WalletID), a.KeyRef, string(a.NodeRole), string(a.Secret.Type), a.Secret.LogicalKey, a.ActiveConfigID, string(a.Secret.Type.Purpose()))
	b = binary.BigEndian.AppendUint64(b, uint64(a.DataKeyVersion))
	b = binary.BigEndian.AppendUint32(b, uint32(a.EnvelopeVersion))
	return EncodedSecretAAD{data: string(b)}, nil
}

func BuildInstanceKeyWrapContext(c KeyWrapContext) (EncodedKeyWrapContext, error) {
	if err := c.Validate(); err != nil {
		return EncodedKeyWrapContext{}, err
	}
	if c.Scope.Kind != ScopeInstance {
		return EncodedKeyWrapContext{}, domaincore.ErrScopeMismatch
	}
	b := []byte(instanceKeyWrapDomain)
	b = appendAADText(b, c.Environment, string(c.Scope.InstanceID), string(c.NodeRole))
	b = binary.BigEndian.AppendUint64(b, uint64(c.DataKeyVersion))
	b = appendAADText(b, c.ProtectorID)
	return EncodedKeyWrapContext{data: string(b)}, nil
}

func BuildWalletKeyWrapContext(c KeyWrapContext) (EncodedKeyWrapContext, error) {
	if err := c.Validate(); err != nil {
		return EncodedKeyWrapContext{}, err
	}
	if c.Scope.Kind != ScopeWallet {
		return EncodedKeyWrapContext{}, domaincore.ErrScopeMismatch
	}
	b := []byte(walletKeyWrapDomain)
	b = appendAADText(b, c.Environment, string(c.Scope.InstanceID), string(c.Scope.WalletID), string(c.NodeRole))
	b = binary.BigEndian.AppendUint64(b, uint64(c.DataKeyVersion))
	b = appendAADText(b, c.ProtectorID)
	return EncodedKeyWrapContext{data: string(b)}, nil
}

// Called only after validation bounds every token well below uint32. Prefixing
// each string's byte length prevents collisions from valid ':' / '_' / '.' IDs.
func appendAADText(b []byte, fields ...string) []byte {
	for _, field := range fields {
		b = binary.BigEndian.AppendUint32(b, uint32(len(field)))
		b = append(b, field...)
	}
	return b
}

func bindingBytes(data string) ([]byte, error) {
	if data == "" {
		return nil, domaincore.ErrInvalidArgument
	}
	return []byte(data), nil
}

func bindingHash(data string) ([32]byte, error) {
	if data == "" {
		return [32]byte{}, domaincore.ErrInvalidArgument
	}
	return sha256.Sum256([]byte(data)), nil
}

func (a EncodedSecretAAD) Bytes() ([]byte, error) { return bindingBytes(a.data) }

func (a EncodedSecretAAD) Hash() ([32]byte, error) { return bindingHash(a.data) }

func (c EncodedKeyWrapContext) Bytes() ([]byte, error) { return bindingBytes(c.data) }

func (c EncodedKeyWrapContext) Hash() ([32]byte, error) { return bindingHash(c.data) }

const redactedBinding = "[REDACTED SECRET CONTEXT]"

func (EncodedSecretAAD) Format(s fmt.State, _ rune) { _, _ = s.Write([]byte(redactedBinding)) }

func (EncodedKeyWrapContext) Format(s fmt.State, _ rune) { _, _ = s.Write([]byte(redactedBinding)) }

func (EncodedSecretAAD) LogValue() slog.Value { return slog.StringValue(redactedBinding) }

func (EncodedKeyWrapContext) LogValue() slog.Value { return slog.StringValue(redactedBinding) }

func (EncodedSecretAAD) MarshalJSON() ([]byte, error) { return nil, domaincore.ErrSecretEncoding }

func (EncodedKeyWrapContext) MarshalJSON() ([]byte, error) { return nil, domaincore.ErrSecretEncoding }

func (*EncodedSecretAAD) UnmarshalJSON([]byte) error { return domaincore.ErrSecretEncoding }

func (*EncodedKeyWrapContext) UnmarshalJSON([]byte) error { return domaincore.ErrSecretEncoding }
