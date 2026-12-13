package management

import (
	"context"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	peerport "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/peering"
)

func (s *Service) PeerTLSIdentity(ctx context.Context, pid string) (peerport.TLSIdentity, error) {
	if s == nil || ctx == nil || s.d.Pairings == nil {
		return nil, core.ErrInvalidArgument
	}
	select {
	case s.serial <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	lease := s.instance
	<-s.serial
	return s.d.Pairings.TLSIdentity(ctx, lease, pid)
}
func (s *Service) VerifyPeerTLS(ctx context.Context, der []byte) (model.CertificateStatement, error) {
	if s == nil || ctx == nil || s.d.Pairings == nil {
		return model.CertificateStatement{}, core.ErrInvalidArgument
	}
	select {
	case s.serial <- struct{}{}:
	case <-ctx.Done():
		return model.CertificateStatement{}, ctx.Err()
	}
	lease := s.instance
	<-s.serial
	return s.d.Pairings.VerifyTLS(ctx, lease, der)
}
func (s *Service) HandlePeer(ctx context.Context, p peerport.TransportIdentity, q model.PeerRequest) (model.Result, error) {
	if s == nil || ctx == nil || s.d.Pairings == nil {
		return model.Result{}, core.ErrInvalidArgument
	}
	select {
	case s.serial <- struct{}{}:
	case <-ctx.Done():
		return model.Result{}, ctx.Err()
	}
	lease := s.instance
	<-s.serial
	return s.d.Pairings.Handle(ctx, lease, p, q)
}
func (s *Service) InstallPeerCaller(c peerport.Caller) error {
	if s == nil || s.d.Pairings == nil {
		return core.ErrInvalidArgument
	}
	return s.d.Pairings.InstallPeerCaller(c)
}
