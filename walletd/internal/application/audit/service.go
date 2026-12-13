package audit

import (
	"context"
	"errors"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/audit"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	secret "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	protocol "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"time"
)

type SigningIdentity struct {
	InstanceID  core.InstanceID
	Environment string
	Actor       core.NodeRole
	KeyID       identity.SigningKeyID
	Version     core.StateVersion
}

// Runtime supplies short-lived typed signing only; no seed or digest API.
type Runtime interface {
	BeginAudit(context.Context, secret.InstanceUnlockLease) (Session, error)
}
type Session interface {
	Identity() SigningIdentity
	SignAudit(context.Context, storage.TxPorts, model.Event) (model.SignedEvent, error)
	Close()
}
type Service struct {
	codec protocol.AuditCodec
	now   func() time.Time
}

func New(c protocol.AuditCodec, now func() time.Time) (*Service, error) {
	if c == nil || now == nil {
		return nil, core.ErrInvalidArgument
	}
	return &Service{c, now}, nil
}

// Provisional result only: caller owns the UOW and may publish after COMMIT.
func (s *Service) Append(ctx context.Context, tx storage.TxPorts, signer Session, q model.Request) (out model.SignedEvent, err error) {
	defer func() {
		if err != nil {
			out = model.SignedEvent{}
		}
	}()
	if s == nil || ctx == nil || tx == nil || signer == nil || q.Validate() != nil {
		return out, core.ErrInvalidArgument
	}
	id := signer.Identity()
	if id.InstanceID != q.Chain.Wallet.InstanceID || id.Environment != q.Chain.Environment || id.Actor != q.Chain.Actor {
		return out, core.ErrScopeMismatch
	}
	old, e := tx.Audits().Get(ctx, q.Chain, q.EventID)
	if e == nil {
		if !q.Matches(old.Event) {
			return out, core.ErrIdempotencyConflict
		}
		return old, nil
	}
	if !errors.Is(e, core.ErrNotFound) {
		return out, e
	}
	head, e := tx.Audits().Head(ctx, q.Chain)
	if e != nil {
		return out, e
	}
	if uint64(head.Sequence) >= core.MaxVersion {
		return out, core.ErrInvalidTransition
	}
	event := model.Event{Version: model.Version, Chain: q.Chain, EventID: q.EventID, Sequence: head.Sequence + 1, PreviousHash: head.Hash, RelatedHash: q.RelatedHash, Fact: q.Fact, KeyID: id.KeyID, KeyVersion: id.Version, CreatedAt: s.now()}
	out, e = signer.SignAudit(ctx, tx, event)
	if e != nil {
		return out, e
	}
	if out.Event != event {
		return out, core.ErrIdentityOperationFailed
	}
	_, e = tx.Audits().Append(ctx, head, out)
	return out, e
}

// Verify a complete paged chain. A trusted retained anchor detects truncation
// or a changed prefix; a self-consistent old DB+Head alone cannot prove freshness.
func (s *Service) VerifyChain(ctx context.Context, tx storage.TxPorts, c model.Chain, anchor model.Head) (model.Head, error) {
	if s == nil || ctx == nil || tx == nil || anchor.Validate() != nil || anchor.Chain != c {
		return model.Head{}, core.ErrInvalidArgument
	}
	head, e := tx.Audits().Head(ctx, c)
	if e != nil {
		return model.Head{}, e
	}
	if anchor.Sequence > head.Sequence {
		return model.Head{}, core.ErrVersionConflict
	}
	current := model.Head{Chain: c}
	anchored := anchor.Sequence == 0
	for current.Sequence < head.Sequence {
		page, e := tx.Audits().ListAfter(ctx, c, uint64(current.Sequence), 100)
		if e != nil {
			return model.Head{}, e
		}
		if len(page) == 0 {
			return model.Head{}, core.ErrStorageFailure
		}
		for _, v := range page {
			if v.Event.Sequence != current.Sequence+1 || v.Event.PreviousHash != current.Hash {
				return model.Head{}, core.ErrStorageFailure
			}
			h, e := s.codec.HashSignedAudit(v)
			if e != nil {
				return model.Head{}, e
			}
			current.Sequence = v.Event.Sequence
			current.Hash = h
			if current.Sequence == anchor.Sequence {
				if current.Hash != anchor.Hash {
					return model.Head{}, core.ErrVersionConflict
				}
				anchored = true
			}
		}
	}
	if current != head || !anchored {
		return model.Head{}, core.ErrStorageFailure
	}
	return head, ctx.Err()
}
