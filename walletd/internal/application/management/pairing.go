package management

import (
	"context"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"

	wm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
)

// Borrow this manager's actual instance lease. There is no second cache or
// client-selected lease; local wallet and pairing work share the same lifecycle.
func (s *Service) PreparePairing(ctx context.Context, q pairing.DraftRequest) (pairing.View, error) {
	if s == nil || ctx == nil || s.d.Pairings == nil {
		return pairing.View{}, core.ErrInvalidArgument
	}
	if e := s.enter(ctx); e != nil {
		return pairing.View{}, e
	}
	defer s.leave()
	return s.d.Pairings.Prepare(ctx, s.instance, q)
}

func (s *Service) PeerControl(ctx context.Context, q peering.OwnerRequest) (peering.Result, error) {
	if s == nil || ctx == nil || s.d.Pairings == nil {
		return peering.Result{}, core.ErrInvalidArgument
	}
	select {
	case s.serial <- struct{}{}:
	case <-ctx.Done():
		return peering.Result{}, ctx.Err()
	}
	lease := s.instance
	<-s.serial
	// A policy update can arrive on an independent Owner connection during signing.
	// Wait only for storage admission, before authentication or command execution.
	if q.Body.Action == peering.PolicyReserve || q.Body.Action == peering.PolicyInstall {
		ctx = storage.PeerAdmission(ctx)
	}
	return s.d.Pairings.OwnerControl(ctx, lease, q)
}
func (s *Service) ReadPairing(ctx context.Context, q pairing.ReadRequest) (pairing.View, error) {
	if s == nil || ctx == nil || s.d.Pairings == nil {
		return pairing.View{}, core.ErrInvalidArgument
	}
	if e := s.enter(ctx); e != nil {
		return pairing.View{}, e
	}
	defer s.leave()
	return s.d.Pairings.Read(ctx, s.instance, q)
}

func (s *Service) AuthorizePairing(ctx context.Context, q pairing.AuthorizationRequest) (pairing.Outcome, error) {
	if s == nil || ctx == nil || s.d.Pairings == nil {
		return pairing.Outcome{}, core.ErrInvalidArgument
	}
	if e := s.enter(ctx); e != nil {
		return pairing.Outcome{}, e
	}
	defer s.leave()
	return s.d.Pairings.Authorize(ctx, s.instance, q)
}

func (s *Service) SubmitOwnerTask(ctx context.Context, q pairing.SignedTask) (pairing.TaskRecord, error) {
	if s == nil || ctx == nil || s.d.Pairings == nil {
		return pairing.TaskRecord{}, core.ErrInvalidArgument
	}
	select {
	case s.serial <- struct{}{}:
	case <-ctx.Done():
		return pairing.TaskRecord{}, ctx.Err()
	}
	lease := s.instance
	<-s.serial
	return s.d.Pairings.SubmitTask(ctx, lease, q)
}
func (s *Service) ReceiveTaskInput(ctx context.Context, q pairing.SignedTask, box []byte) (pairing.TaskRecord, error) {
	return s.TaskParticipant().ReceiveInput(ctx, q, box)
}
func (s *Service) ExportTaskBackup(ctx context.Context, q pairing.SignedTask, proof identity.SignedOwnerCommand, box []byte) (wm.ConfigBackup, error) {
	return s.TaskParticipant().ExportBackup(ctx, q, proof, box)
}
