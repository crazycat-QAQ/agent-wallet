package pairing

import (
	"context"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
)

func (s *Sessions) RotateOwnDevice(ctx context.Context, q identity.DeviceRotationRequest) (identity.CredentialRotationResult, error) {
	if s == nil || ctx == nil || s.d.Rotations == nil {
		return identity.CredentialRotationResult{}, core.ErrInvalidArgument
	}
	return s.d.Rotations.RotateDevice(ctx, q)
}
func (s *Service) RotateOwnDevice(ctx context.Context, q identity.DeviceRotationRequest) (identity.CredentialRotationResult, error) {
	if s == nil || s.d.Sessions == nil {
		return identity.CredentialRotationResult{}, core.ErrInvalidArgument
	}
	return s.d.Sessions.RotateOwnDevice(ctx, q)
}
