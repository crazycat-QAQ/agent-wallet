package protocol

import (
	"context"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
)

type CredentialRotationCodec interface {
	EncodeOwnerRotationBody(identitymodel.OwnerRotationBody) ([]byte, error)
	HashOwnerRotationBody(identitymodel.OwnerRotationBody) (identitymodel.MessageDigest, error)
	EncodeAgentRotationBody(identitymodel.AgentRotationBody) ([]byte, error)
	HashAgentRotationBody(identitymodel.AgentRotationBody) (identitymodel.MessageDigest, error)
	EncodeDeviceRotationBody(identitymodel.DeviceRotationBody) ([]byte, error)
	HashDeviceRotationBody(identitymodel.DeviceRotationBody) (identitymodel.MessageDigest, error)
	EncodeDeviceRotationStatement(identitymodel.DeviceRotationStatement) ([]byte, error)
	HashDeviceRotationStatement(identitymodel.DeviceRotationStatement) (identitymodel.MessageDigest, error)
	EncodeRotationResolutionBody(identitymodel.RotationResolutionBody) ([]byte, error)
	HashRotationResolutionBody(identitymodel.RotationResolutionBody) (identitymodel.MessageDigest, error)
}

// Additional typed lifecycle signing only. Not an arbitrary digest signer or
// a new method on DeviceKeyHandle. Each seed must match one of the statement's
// exact keys; the caller owns/destroys it after this synchronous call.
type DeviceRotationSignatures interface {
	SignDeviceRotation(context.Context, secretmodel.SecretBytes, identitymodel.DeviceRotationStatement) (identitymodel.MessageSignature, error)
	VerifyDeviceRotation(context.Context, identitymodel.IdentityPublicKey, identitymodel.DeviceRotationStatement, identitymodel.MessageSignature) error
}
