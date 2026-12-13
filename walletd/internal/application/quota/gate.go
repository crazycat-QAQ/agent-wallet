package quota

import (
	"bytes"
	"context"
	"errors"
	audit "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/audit"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	secret "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	signing "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/signing"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

func (s *Service) LockExposure(ctx context.Context, lease secret.InstanceUnlockLease, q model.LockExposureRequest) (model.GateRecord, error) {
	return s.lock(ctx, lease, q, nil)
}
func (s *Service) lock(ctx context.Context, lease secret.InstanceUnlockLease, q model.LockExposureRequest, expected *signing.ApprovedSigningState) (out model.GateRecord, err error) {
	defer func() {
		if recover() != nil {
			err = core.ErrSigningUncertain
		}
		if err != nil {
			out = model.GateRecord{}
		}
	}()
	if s == nil || ctx == nil || lease.Validate() != nil || q.Validate() != nil || lease.InstanceID != q.Ref.Wallet.InstanceID {
		return out, core.ErrInvalidArgument
	}
	if q.Mode != core.WalletLocalHD {
		return out, core.ErrSigningUnavailable
	}
	q = q.Clone()
	if e := s.enter(ctx); e != nil {
		return out, e
	}
	defer s.leave()
	ss, e := s.begin(ctx, lease)
	if e != nil {
		return out, e
	}
	defer ss.close()
	xs, e := s.d.ExposureRuntime.BeginExposure(ctx, lease)
	if e != nil {
		return out, e
	}
	defer xs.Close()
	err = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		_, e := tx.Quota().Exposure(c, q.Ref)
		if e == nil {
			return core.ErrSigningUncertain
		}
		if !errors.Is(e, core.ErrNotFound) {
			return e
		}
		state, d, e := s.resolve(c, tx, q.Ref, "")
		if e != nil {
			return e
		}
		if expected != nil && state.CanonicalTime() != expected.CanonicalTime() {
			return core.ErrSigningInputMismatch
		}
		if state.Input.PlanHash != [32]byte(q.PlanHash) || state.Input.ReservationID != q.ReservationID || state.Input.AuthorizationReceiptHash != [32]byte(q.AuthorizationHash) {
			return core.ErrSigningInputMismatch
		}
		entry, e := tx.Quota().Get(c, q.Ref)
		if e != nil {
			return e
		}
		if e := s.d.Networks.Check(entry.Plan.Binding.Selection, entry.EVM); e != nil {
			return e
		}
		auth, e := tx.Quota().Authorization(c, q.Ref)
		if e != nil {
			return e
		}
		if xs.Identity() != auth.Receipt.Authority {
			return core.ErrAuthorizationDenied
		}
		snap, e := verifiedSnapshot(c, tx, model.ScopeOf(q.Ref))
		if e != nil {
			return e
		}
		p, e := tx.Policies().GetCurrent(c, q.Ref.Wallet)
		if e != nil {
			return e
		}
		now := s.d.Now().UTC()
		if now.Before(d.EvaluatedAt) || !now.Before(entry.ValidUntil) {
			return core.ErrInvalidTransition
		}
		if _, e = model.Assess(p.Signed.Manifest.Fields().Rules, snap, auth.Receipt.Reservation, now, true); e != nil {
			return e
		}
		receipt := model.ExposureReceipt{Version: 1, Request: q, Reservation: auth.Receipt.Reservation, Sequence: snap.Head.Version + 1, JobVersion: 4, Authority: xs.Identity(), LockedAt: now}
		expectedBytes, e := s.d.Exposures.EncodeExposure(receipt)
		if e != nil {
			return e
		}
		signed, e := xs.SignExposure(c, tx, receipt)
		if e != nil {
			return e
		}
		actual, e := s.d.Exposures.EncodeExposure(signed.Receipt)
		if e != nil || !bytes.Equal(expectedBytes, actual) {
			return core.ErrSigningInputMismatch
		}
		hash, e := s.d.Exposures.HashSignedExposure(signed)
		if e != nil {
			return e
		}
		if e = s.record(c, tx, ss, q.Ref, audit.ExposureLocked, "gate", receipt.Sequence, [32]byte(hash), true); e != nil {
			return e
		}
		out, e = tx.Quota().LockExposure(c, snap.Head, signed)
		if e != nil {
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
