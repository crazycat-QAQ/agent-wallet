package management

import (
	"context"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/pairing"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

func (s *Service) EnsureSigningPolicy(ctx context.Context, pid string, w core.WalletID, profile string) error {
	return s.TaskParticipant().EnsurePolicyCurrent(ctx, pid, w, profile)
}
func (s *Service) TaskParticipant() *pairing.TaskParticipant {
	return pairing.NewTaskParticipant(s.d.Pairings, s.mpcLease)
}
func (s *Service) CheckMPCBinding(ctx context.Context, tx storage.TxPorts, pid string, d m.Descriptor) error {
	if s == nil || s.d.Pairings == nil {
		return core.ErrAuthorizationDenied
	}
	return s.d.Pairings.CheckMPCBinding(ctx, tx, pid, d)
}
func (s *Service) SignMPCHandshake(ctx context.Context, pid string, r m.Record, ack bool) (identity.SignedPeerEnvelope, error) {
	lease, e := s.mpcLease(ctx)
	if e != nil {
		return identity.SignedPeerEnvelope{}, e
	}
	return s.d.Pairings.SignMPCControl(ctx, lease, pid, r, ack)
}
func (s *Service) mpcLease(ctx context.Context) (secret.InstanceUnlockLease, error) {
	if s == nil || ctx == nil || s.d.Pairings == nil {
		return secret.InstanceUnlockLease{}, core.ErrAuthorizationDenied
	}
	select {
	case s.serial <- struct{}{}:
	case <-ctx.Done():
		return secret.InstanceUnlockLease{}, ctx.Err()
	}
	lease := s.instance
	<-s.serial
	return lease, nil
}
func (s *Service) CheckMPCLive(ctx context.Context, d m.Descriptor) error {
	lease, e := s.mpcLease(ctx)
	if e != nil {
		return e
	}
	return s.d.Pairings.RoundDevice(ctx, lease, d)
}
func (s *Service) SignMPCRound(ctx context.Context, pid string, h m.Header, p []byte) (m.Envelope, error) {
	lease, e := s.mpcLease(ctx)
	if e != nil {
		return m.Envelope{}, e
	}
	return s.d.Pairings.SignMPCRound(ctx, lease, pid, h, p)
}

func (s *Service) SignMPCOpeningStop(ctx context.Context, pid string, r m.Record, c m.Control) (identity.SignedPeerEnvelope, error) {
	lease, e := s.mpcLease(ctx)
	if e != nil {
		return identity.SignedPeerEnvelope{}, e
	}
	return s.d.Pairings.SignOpeningStop(ctx, lease, pid, r, c)
}
