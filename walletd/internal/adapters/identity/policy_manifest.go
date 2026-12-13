package identity

import (
	"context"
	"crypto/ed25519"
	"reflect"

	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	policymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/policy"
	protocolports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
)

type PolicySignatures struct {
	codec protocolports.PolicyManifestCodec
}

var _ protocolports.PolicyManifestSignatures = (*PolicySignatures)(nil)

func NewPolicySignatures(codec protocolports.PolicyManifestCodec) (*PolicySignatures, error) {
	if codec == nil {
		return nil, domaincore.ErrInvalidArgument
	}
	switch reflect.ValueOf(codec).Kind() {
	case reflect.Pointer, reflect.Map, reflect.Slice, reflect.Func, reflect.Chan, reflect.Interface:
		if reflect.ValueOf(codec).IsNil() {
			return nil, domaincore.ErrInvalidArgument
		}
	}
	return &PolicySignatures{codec: codec}, nil
}

// Does not check current credentials, time or version history; the application
// supplies the trusted Owner key and performs those checks. No signing method.
func (s *PolicySignatures) VerifyPolicyManifest(ctx context.Context, owner identitymodel.IdentityPublicKey, signed policymodel.SignedManifest) error {
	if s == nil || s.codec == nil {
		return domaincore.ErrIdentityUnavailable
	}
	if ctx == nil {
		return domaincore.ErrInvalidArgument
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := signed.Validate(); err != nil {
		return err
	}
	f := signed.Manifest.Fields()
	if err := validatePublicKey(owner); err != nil {
		return err
	}
	if err := validatePublicKey(f.Agent.Key.PublicKey); err != nil {
		return err
	}
	if keyID(owner) != f.OwnerKeyID || owner == f.Agent.Key.PublicKey {
		return domaincore.ErrIdentityKeyMismatch
	}
	digest, err := s.codec.HashManifest(signed.Manifest)
	if cancelled := ctx.Err(); cancelled != nil {
		return cancelled
	}
	if err != nil || digest == (policymodel.ManifestHash{}) {
		return domaincore.ErrIdentityOperationFailed
	}
	valid := ed25519.Verify(owner[:], digest[:], signed.Signature[:])
	if err := ctx.Err(); err != nil {
		return err
	}
	if !valid {
		return domaincore.ErrIdentitySignatureInvalid
	}
	return nil
}
