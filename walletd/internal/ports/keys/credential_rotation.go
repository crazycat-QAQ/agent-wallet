package keys

import (
	"context"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
)

// Internal normal rotation only. Owner/Agent private keys remain external;
// their next-key proofs are public signatures. Device seed generation/encryption
// stays in walletd. The password is consumed transiently, never signed or stored.
// Resolve requires a NEW command signed by the CURRENT Owner, especially after
// the original Owner has been revoked by a successful Owner rotation.
type CredentialRotationService interface {
	RotateOwner(context.Context, identitymodel.OwnerRotationRequest) (identitymodel.CredentialRotationResult, error)
	RotateAgent(context.Context, identitymodel.AgentRotationRequest) (identitymodel.CredentialRotationResult, error)
	RotateDevice(context.Context, identitymodel.DeviceRotationRequest) (identitymodel.CredentialRotationResult, error)
	Resolve(context.Context, identitymodel.RotationResolutionRequest) (identitymodel.CredentialRotationResult, error)
}
