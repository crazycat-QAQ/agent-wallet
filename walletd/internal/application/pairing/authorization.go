package pairing

import (
	"context"
	"errors"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

// Authorize accepts a direct Owner command for THIS instance over the shared
// Authorization body. It never registers the other device as a trusted peer.
func (s *Sessions) Authorize(ctx context.Context, lease secret.InstanceUnlockLease, q model.AuthorizationRequest) (out model.Outcome, err error) {
	if s == nil || ctx == nil || q.Body.Validate() != nil || q.Proof.Validate() != nil {
		return out, core.ErrInvalidArgument
	}
	if e := s.enter(ctx); e != nil {
		return out, e
	}
	defer s.leave()
	hash, e := s.d.Codec.HashPairingAuthorization(q.Body)
	if e != nil {
		return out, e
	}
	p, e := s.owner(ctx, q.Proof, identity.ActionPairingAuthorize, hash)
	if e != nil {
		return out, e
	}
	h, e := s.device(ctx, lease)
	if e != nil {
		return out, e
	}
	defer h.Destroy()
	op := core.OperationID(q.Proof.Message.Request.RequestID)
	if _, known, e := s.known(ctx, op); e != nil {
		return out, e
	} else if known {
		r, rejection, e := s.resumeWithDecision(ctx, p, q.Proof)
		if e != nil {
			return out, e
		}
		v, e := s.view(ctx, r)
		if e != nil {
			return out, e
		}
		return model.Outcome{View: v, Rejection: rejection}, nil
	}
	var old model.Record
	e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		if e := s.current(tx.Context(), tx, p, h.Identity()); e != nil {
			return e
		}
		var e error
		old, e = tx.Pairings().Get(tx.Context(), s.d.Instance, q.Body.PairingID)
		return e
	})
	missing := errors.Is(e, core.ErrNotFound)
	if e != nil && !missing {
		return out, e
	}
	now := s.d.Now().UTC()
	if !core.ValidTime(now) {
		return out, core.ErrInvalidTransition
	}
	at := identity.MessageTime(now.UnixMilli())
	var next model.Session
	previous := identity.MessageDigest{}
	kind := model.OwnerAuthorized
	rejection := model.NoRejection
	if missing {
		if q.Body.Environment != s.d.Environment {
			return out, core.ErrScopeMismatch
		}
		if e = s.checkDevices(q.Body.Devices, h.Identity()); e != nil {
			return out, e
		}
		if at < q.Body.IssuedAt || at >= q.Body.ExpiresAt {
			return out, core.ErrAuthenticationExpired
		}
		next = model.Session{Authorization: q.Body, AuthorizationHash: hash, State: model.Authorized, Version: 1, UpdatedAt: at}
	} else {
		next = old.Event.Checkpoint.Session
		previous = old.Hash
		if e = s.checkDevices(next.Authorization.Devices, h.Identity()); e != nil {
			return out, e
		}
		if next.State == model.Authorized {
			return out, core.ErrAlreadyExists
		}
		if next.State != model.Created {
			return out, core.ErrInvalidTransition
		}
		if at < next.UpdatedAt {
			return out, core.ErrInvalidTransition
		}
		next.Version++
		next.UpdatedAt = at
		if at >= next.Authorization.ExpiresAt {
			next.State = model.Expired
			kind = model.SessionExpired
			rejection = model.AuthorizationExpired
		} else if next.Authorization != q.Body {
			next.Attempts++
			if next.Attempts == model.MaxPairingAttempts {
				next.State = model.Failed
			}
			kind = model.AttemptRejected
			rejection = model.AuthorizationMismatch
		} else {
			if at < q.Body.IssuedAt {
				return out, core.ErrAuthenticationExpired
			}
			next.State = model.Authorized
			next.AuthorizationHash = hash
		}
	}
	raw, e := s.d.Codec.EncodePairingAuthorization(q.Body)
	if e != nil {
		return out, e
	}
	event, e := s.sign(ctx, h, next, previous, p, q.Proof, raw, kind, rejection)
	if e != nil {
		return out, e
	}
	r, e := s.commit(ctx, p, h, event)
	if e != nil {
		return out, e
	}
	v, e := s.view(ctx, r)
	if e != nil {
		return out, e
	}
	return model.Outcome{View: v, Rejection: rejection}, nil
}

func (s *Service) AuthorizePairing(ctx context.Context, q model.AuthorizationRequest) (model.Outcome, error) {
	if s == nil || ctx == nil || s.d.Sessions == nil {
		return model.Outcome{}, core.ErrInvalidArgument
	}
	select {
	case s.serial <- struct{}{}:
		defer func() { <-s.serial }()
	case <-ctx.Done():
		return model.Outcome{}, ctx.Err()
	}
	return s.d.Sessions.Authorize(ctx, s.instance, q)
}
