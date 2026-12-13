// Package keyderivation derives bounded, purpose-specific keys from random
// IDK/WDK material. It provides no key generation, storage or unlock capability.
package keyderivation

import (
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	cryptoports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/crypto"
)

const (
	extractSaltLabelV1  = "walletd/data-key-extract/hkdf-sha256/v1"
	purposeInfoDomainV1 = "walletd/data-key-purpose/v1\x00"
)

// HKDFSHA256 implements the fixed v1 profile using the standard library's full
// HKDF Extract+Expand. The zero value is ready to use; no knobs allow callers to
// substitute password salt, weaken the hash or choose arbitrary HKDF labels.
type HKDFSHA256 struct{}

var _ cryptoports.PurposeKeyDeriver = HKDFSHA256{}

func (HKDFSHA256) Derive(key secretmodel.SecretBytes, binding secretmodel.DataKeyContext, purpose secretmodel.SecretPurpose) (secretmodel.SecretBytes, error) {
	return deriveWith(key, binding, purpose, hkdfSHA256)
}

func hkdfSHA256(key []byte, info string) ([]byte, error) {
	// A fixed public salt, independent of key/password/wrapper state. Random
	// input keys already supply entropy; this salt is domain separation only.
	salt := sha256.Sum256([]byte(extractSaltLabelV1))
	return hkdf.Key(sha256.New, key, salt[:], info, secretmodel.DataKeyBytes)
}

// The private primitive seam permits deterministic fault/lifecycle tests; the
// only production caller fixes it to crypto/hkdf.Key via hkdfSHA256 above.
func deriveWith(key secretmodel.SecretBytes, binding secretmodel.DataKeyContext, purpose secretmodel.SecretPurpose, primitive func([]byte, string) ([]byte, error)) (result secretmodel.SecretBytes, err error) {
	if err = binding.ValidatePurpose(purpose); err != nil {
		return secretmodel.SecretBytes{}, err
	}
	if primitive == nil {
		return secretmodel.SecretBytes{}, domaincore.ErrKeyDerivation
	}
	info := purposeInfo(binding, purpose)
	completed := false
	defer func() {
		if !completed || err != nil {
			result.Destroy()
			result = secretmodel.SecretBytes{}
		}
	}()
	err = key.Use(func(raw []byte) error {
		if len(raw) != secretmodel.DataKeyBytes {
			return domaincore.ErrInvalidArgument
		}
		derived, deriveErr := primitive(raw, info)
		defer clear(derived)
		if deriveErr != nil || len(derived) != secretmodel.DataKeyBytes {
			return domaincore.ErrKeyDerivation
		}
		var err error
		result, err = secretmodel.NewSecretBytes(derived)
		return err
	})
	if err != nil {
		return result, err
	} // Includes destruction while the key was borrowed.
	completed = true
	return result, nil
}

// Called only after validation bounds all fields. Explicit lengths prevent
// collisions between IDs containing ':' and other allowed token characters.
// This encoding is independent of AAD and signed-message Canonical CBOR.
func purposeInfo(c secretmodel.DataKeyContext, purpose secretmodel.SecretPurpose) string {
	b := []byte(purposeInfoDomainV1)
	for _, field := range []string{c.Environment, string(c.Scope.Kind), string(c.Scope.InstanceID), string(c.Scope.WalletID), string(c.NodeRole)} {
		b = binary.BigEndian.AppendUint32(b, uint32(len(field)))
		b = append(b, field...)
	}
	b = binary.BigEndian.AppendUint64(b, uint64(c.DataKeyVersion))
	b = binary.BigEndian.AppendUint32(b, uint32(len(purpose)))
	b = append(b, purpose...)
	return string(b)
}
