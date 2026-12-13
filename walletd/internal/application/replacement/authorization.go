package replacement

import (
	"context"
	"errors"
	audit "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/audit"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	quota "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/replacement"
	secret "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	signing "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/signing"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

func (s *Service) Reserve(ctx context.Context, lease secret.InstanceUnlockLease, ref job.JobRef) (out model.Certificate, err error) {
	defer func() {
		if recover() != nil {
			err = core.ErrAuthorizationUnavailable
		}
		if err != nil {
			out = model.Certificate{}
		}
	}()
	if s == nil || ctx == nil || ref.Validate() != nil || lease.Validate() != nil || lease.InstanceID != ref.Wallet.InstanceID {
		return out, core.ErrInvalidArgument
	}
	if e := s.enter(ctx); e != nil {
		return out, e
	}
	defer s.leave()
	ss, e := s.begin(ctx, lease)
	if e != nil {
		return out, e
	}
	defer ss.close()
	err = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		r, e := tx.Replacements().Get(c, ref)
		if e != nil {
			return e
		}
		if r.State != model.Confirmed && r.State != model.Authorized {
			return core.ErrInvalidTransition
		}
		a, e := s.assess(c, tx, r, false)
		if e != nil {
			return e
		}
		if r.State == model.Authorized {
			out, e = tx.Replacements().Certificate(c, ref, "AUTHORIZATION")
			if e != nil {
				return e
			}
			if !s.d.Now().Before(out.Body.Reservation.ValidUntil) {
				return core.ErrInvalidTransition
			}
			return nil
		}
		now := s.d.Now().UTC()
		entry, e := s.entry(r, a, now)
		if e != nil {
			return e
		}
		snap, e := s.snapshot(c, tx, quota.ScopeOf(ref))
		if e != nil {
			return e
		}
		if r.Request.Body.Kind.UsesWalletPolicy() {
			if _, e = quota.Assess(a.Rules, snap, entry, now, false); e != nil {
				return e
			}
		} else {
			g, e := tx.Replacements().Grant(c, ref.Wallet, r.Request.Body.GrantID)
			if e != nil {
				return e
			}
			if e = model.CheckRepairBudget(g.Body, snap, entry, false); e != nil {
				return e
			}
		}
		body := model.CertificateBody{Stage: "AUTHORIZATION", Ref: ref, Kind: r.Request.Body.Kind, Principal: r.Request.Proof.Principal(), Reservation: entry, Anchor: r.Anchor, GrantHash: r.Request.Body.GrantHash, RulesHash: a.RulesHash, WalletVersion: a.WalletVersion, AgentVersion: a.AgentVersion, OwnerVersion: a.OwnerVersion, Sequence: snap.Head.Version + 1, CreatedAt: now}
		hash, e := s.d.Codec.HashCertificateBody(body)
		if e != nil {
			return e
		}
		device, e := s.fact(c, tx, ss, ref, quota.EventID(ref, "variant-auth"), audit.Authorized, body.Sequence, hash, true)
		if e != nil {
			return e
		}
		out = model.Certificate{Body: body, Device: device}
		if e := s.d.Networks.Check(entry.Plan.Binding.Selection, entry.EVM); e != nil {
			return e
		}
		if e = tx.Replacements().Authorize(c, snap.Head, out); e != nil {
			return e
		}
		end := s.d.Now()
		if !core.ValidTime(end) || end.Before(now) || !end.Before(entry.ValidUntil) {
			return core.ErrInvalidTransition
		}
		return c.Err()
	})
	return
}
func (s *Service) lock(ctx context.Context, lease secret.InstanceUnlockLease, ref job.JobRef, attempt string, expected *signing.ApprovedSigningState) (out model.Certificate, err error) {
	defer func() {
		if recover() != nil {
			err = core.ErrSigningUncertain
		}
		if err != nil {
			out = model.Certificate{}
		}
	}()
	if s == nil || ctx == nil || ref.Validate() != nil || lease.Validate() != nil || lease.InstanceID != ref.Wallet.InstanceID || !core.ValidToken(attempt, core.MaxIdentifierBytes) {
		return out, core.ErrInvalidArgument
	}
	if e := s.enter(ctx); e != nil {
		return out, e
	}
	defer s.leave()
	ss, e := s.begin(ctx, lease)
	if e != nil {
		return out, e
	}
	defer ss.close()
	err = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		if _, e := tx.Replacements().Certificate(c, ref, "EXPOSURE"); e == nil {
			return core.ErrSigningUncertain
		} else if !errors.Is(e, core.ErrNotFound) {
			return e
		}
		state, a, r, auth, e := s.resolve(c, tx, ref, "")
		if e != nil {
			return e
		}
		if expected != nil && expected.CanonicalTime() != state.CanonicalTime() {
			return core.ErrSigningInputMismatch
		}
		snap, e := s.snapshot(c, tx, quota.ScopeOf(ref))
		if e != nil {
			return e
		}
		now := s.d.Now().UTC()
		if r.Request.Body.Kind.UsesWalletPolicy() {
			if _, e = quota.Assess(a.Rules, snap, auth.Body.Reservation, now, true); e != nil {
				return e
			}
		} else {
			g, e := tx.Replacements().Grant(c, ref.Wallet, r.Request.Body.GrantID)
			if e != nil {
				return e
			}
			if e = model.CheckRepairBudget(g.Body, snap, auth.Body.Reservation, true); e != nil {
				return e
			}
		}
		body := auth.Body
		body.Stage = "EXPOSURE"
		body.AttemptID = attempt
		body.AuthorizationHash, e = s.d.Codec.HashCertificate(auth)
		if e != nil {
			return e
		}
		body.Sequence = snap.Head.Version + 1
		body.CreatedAt = now
		hash, e := s.d.Codec.HashCertificateBody(body)
		if e != nil {
			return e
		}
		device, e := s.fact(c, tx, ss, ref, quota.EventID(ref, "variant-gate"), audit.ExposureLocked, body.Sequence, hash, true)
		if e != nil {
			return e
		}
		out = model.Certificate{Body: body, Device: device}
		if e := s.d.Networks.Check(auth.Body.Reservation.Plan.Binding.Selection, auth.Body.Reservation.EVM); e != nil {
			return e
		}
		if e = tx.Replacements().Lock(c, snap.Head, out); e != nil {
			return e
		}
		end := s.d.Now()
		if !core.ValidTime(end) || end.Before(now) || !end.Before(body.Reservation.ValidUntil) {
			return core.ErrInvalidTransition
		}
		return c.Err()
	})
	return
}
