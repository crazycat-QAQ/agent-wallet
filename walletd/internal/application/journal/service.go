package journal

import (
	"context"
	"errors"
	audit "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/audit"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/journal"
	secret "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	protocol "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"time"
)

type Runtime interface {
	BeginJournal(context.Context, secret.InstanceUnlockLease) (Session, error)
}
type Session interface {
	Identity() model.Authority
	SignCritical(context.Context, storage.TxPorts, model.Record) (model.SignedRecord, error)
	Close()
}
type Service struct {
	codec  protocol.CriticalCodec
	audits protocol.AuditCodec
	now    func() time.Time
}

func New(c protocol.CriticalCodec, a protocol.AuditCodec, now func() time.Time) (*Service, error) {
	if c == nil || a == nil || now == nil {
		return nil, core.ErrInvalidArgument
	}
	return &Service{c, a, now}, nil
}

// Joins the SAME UOW as business, Audit and Outbox. No independent Store/commit
// exists here. The returned record/Head never permits signing before COMMIT.
func (s *Service) Append(ctx context.Context, tx storage.TxPorts, signer Session, c audit.Chain, eventID string) (out model.SignedRecord, err error) {
	defer func() {
		if err != nil {
			out = model.SignedRecord{}
		}
	}()
	if s == nil || ctx == nil || tx == nil || signer == nil || c.Validate() != nil {
		return out, core.ErrInvalidArgument
	}
	id := signer.Identity()
	if id.InstanceID != c.Wallet.InstanceID || id.Environment != c.Environment || id.Actor != c.Actor {
		return out, core.ErrScopeMismatch
	}
	event, e := tx.Audits().Get(ctx, c, eventID)
	if e != nil {
		return out, e
	}
	if !model.Critical(event.Event.Fact.Kind) {
		return out, core.ErrInvalidArgument
	}
	ah, e := s.audits.HashSignedAudit(event)
	if e != nil {
		return out, e
	}
	old, e := tx.Journal().Get(ctx, c, eventID)
	if e == nil {
		if old.Record.AuditHash != ah || old.Record.Fact != event.Event.Fact {
			return out, core.ErrIdempotencyConflict
		}
		return old, nil
	}
	if !errors.Is(e, core.ErrNotFound) {
		return out, e
	}
	head, e := tx.Journal().Head(ctx, c)
	if e != nil {
		return out, e
	}
	if uint64(head.Sequence) >= core.MaxVersion {
		return out, core.ErrInvalidTransition
	}
	record := model.Record{Version: 1, Chain: c, EventID: eventID, Sequence: head.Sequence + 1, PreviousHash: head.Hash, AuditHash: ah, Fact: event.Event.Fact, DeviceID: id.DeviceID, KeyID: id.KeyID, KeyVersion: id.Version, CreatedAt: s.now()}
	out, e = signer.SignCritical(ctx, tx, record)
	if e != nil {
		return out, e
	}
	if out.Record != record {
		return out, core.ErrIdentityOperationFailed
	}
	_, e = tx.Journal().Append(ctx, head, out)
	return out, e
}
func (s *Service) VerifyChain(ctx context.Context, tx storage.TxPorts, c audit.Chain, anchor model.Head) (model.Head, error) {
	if s == nil || ctx == nil || tx == nil || anchor.Validate() != nil || anchor.Chain != c {
		return model.Head{}, core.ErrInvalidArgument
	}
	head, e := tx.Journal().Head(ctx, c)
	if e != nil {
		return model.Head{}, e
	}
	if anchor.Sequence > head.Sequence {
		return model.Head{}, core.ErrVersionConflict
	}
	current := model.Head{Chain: c}
	seen := anchor.Sequence == 0
	for current.Sequence < head.Sequence {
		page, e := tx.Journal().ListAfter(ctx, c, uint64(current.Sequence), 100)
		if e != nil {
			return model.Head{}, e
		}
		if len(page) == 0 {
			return model.Head{}, core.ErrStorageFailure
		}
		for _, v := range page {
			if v.Record.Sequence != current.Sequence+1 || v.Record.PreviousHash != current.Hash {
				return model.Head{}, core.ErrStorageFailure
			}
			h, e := s.codec.HashSignedCritical(v)
			if e != nil {
				return model.Head{}, e
			}
			current.Sequence = v.Record.Sequence
			current.Hash = h
			if current.Sequence == anchor.Sequence {
				if current.Hash != anchor.Hash {
					return model.Head{}, core.ErrVersionConflict
				}
				seen = true
			}
		}
	}
	if current != head || !seen {
		return model.Head{}, core.ErrStorageFailure
	}
	return head, ctx.Err()
}
