package outbox

import (
	"context"
	audit "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/audit"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/outbox"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"time"
)

type Service struct {
	now   func() time.Time
	lease time.Duration
}

func New(now func() time.Time, lease time.Duration) (*Service, error) {
	if now == nil || lease < time.Second || lease > 5*time.Minute {
		return nil, core.ErrInvalidArgument
	}
	return &Service{now, lease}, nil
}
func (s *Service) Enqueue(ctx context.Context, tx storage.TxPorts, c audit.Chain, id string, d []model.Destination) error {
	if s == nil || ctx == nil || tx == nil {
		return core.ErrInvalidArgument
	}
	return tx.Outbox().Enqueue(ctx, c, id, d, s.now())
}

// Claimed results are provisional until the worker's UOW commits. Publication
// occurs afterwards; crash after delivery/before Ack can cause duplicate delivery.
func (s *Service) Claim(ctx context.Context, tx storage.TxPorts, c audit.Chain, worker string, limit int) ([]model.Item, error) {
	if s == nil || ctx == nil || tx == nil {
		return nil, core.ErrInvalidArgument
	}
	now := s.now()
	return tx.Outbox().ClaimBatch(ctx, c, worker, now, now.Add(s.lease), limit)
}
func (s *Service) Delivered(ctx context.Context, tx storage.TxPorts, c model.Claim) error {
	if s == nil || ctx == nil || tx == nil {
		return core.ErrInvalidArgument
	}
	return tx.Outbox().MarkDelivered(ctx, c, s.now())
}
func (s *Service) Retry(ctx context.Context, tx storage.TxPorts, c model.Claim, next time.Time, r model.RetryReason) error {
	if s == nil || ctx == nil || tx == nil {
		return core.ErrInvalidArgument
	}
	return tx.Outbox().MarkRetry(ctx, c, s.now(), next, r)
}
