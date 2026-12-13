package pairing

import (
	"context"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
)

func (s *Service) PeerControl(ctx context.Context, q peering.OwnerRequest) (peering.Result, error) {
	if s == nil || ctx == nil || s.d.Sessions == nil {
		return peering.Result{}, core.ErrInvalidArgument
	}
	select {
	case s.serial <- struct{}{}:
	case <-ctx.Done():
		return peering.Result{}, ctx.Err()
	}
	lease := s.instance
	<-s.serial
	return s.d.Sessions.OwnerControl(ctx, lease, q)
}
