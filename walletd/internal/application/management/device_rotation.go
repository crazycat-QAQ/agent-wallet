package management

import (
	"context"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
)

func (s *Service) RotateOwnDevice(ctx context.Context, q identity.DeviceRotationRequest) (identity.CredentialRotationResult, error) {
	if s == nil || ctx == nil || s.d.Pairings == nil {
		return identity.CredentialRotationResult{}, core.ErrInvalidArgument
	}
	return s.d.Pairings.RotateOwnDevice(ctx, q)
}
