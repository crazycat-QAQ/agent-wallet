package identity

import (
	"context"
	"crypto/ed25519"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	protocolports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
)

var _ protocolports.DeviceRotationSignatures = (*Ed25519)(nil)

func (a *Ed25519) SignDeviceRotation(ctx context.Context, seed secretmodel.SecretBytes, statement identitymodel.DeviceRotationStatement) (result identitymodel.MessageSignature, err error) {
	defer func() {
		if err != nil {
			result = identitymodel.MessageSignature{}
		}
	}()
	if err = a.ready(ctx); err != nil {
		return result, err
	}
	if err = statement.Validate(); err != nil {
		return result, err
	}
	codec, ok := a.codec.(protocolports.CredentialRotationCodec)
	if !ok {
		return result, domaincore.ErrIdentityUnavailable
	}
	if validatePublicKey(statement.PreviousPublicKey) != nil || validatePublicKey(statement.PublicKey) != nil {
		return result, domaincore.ErrInvalidIdentityPublicKey
	}
	hash, err := codec.HashDeviceRotationStatement(statement)
	hash, err = checkedDigest(ctx, hash, err)
	if err != nil {
		return result, err
	}
	err = useDeviceSeed(ctx, seed, func(private ed25519.PrivateKey, public identitymodel.IdentityPublicKey) error {
		if public != statement.PreviousPublicKey && public != statement.PublicKey {
			return domaincore.ErrIdentityKeyMismatch
		}
		sig := ed25519.Sign(private, hash[:])
		defer clear(sig)
		if !ed25519.Verify(public[:], hash[:], sig) {
			return domaincore.ErrIdentityOperationFailed
		}
		result = identitymodel.MessageSignature(sig)
		return nil
	})
	return result, err
}

func (a *Ed25519) VerifyDeviceRotation(ctx context.Context, key identitymodel.IdentityPublicKey, statement identitymodel.DeviceRotationStatement, signature identitymodel.MessageSignature) error {
	if e := a.ready(ctx); e != nil {
		return e
	}
	if e := statement.Validate(); e != nil {
		return e
	}
	if key != statement.PreviousPublicKey && key != statement.PublicKey {
		return domaincore.ErrIdentityKeyMismatch
	}
	codec, ok := a.codec.(protocolports.CredentialRotationCodec)
	if !ok {
		return domaincore.ErrIdentityUnavailable
	}
	return a.verify(ctx, key, identitymodel.MessageHeader{KeyID: identitymodel.IdentityKeyID(key)}, signature, func() (identitymodel.MessageDigest, error) { return codec.HashDeviceRotationStatement(statement) })
}
