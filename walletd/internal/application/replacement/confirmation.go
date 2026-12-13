package replacement

import (
	"bytes"
	"context"
	"encoding/json"
	audit "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/audit"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	quota "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/replacement"
	secret "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

func (s *Service) Confirm(ctx context.Context, q model.ConfirmRequest) (out model.Record, err error) {
	defer func() {
		if recover() != nil {
			err = core.ErrAuthorizationUnavailable
		}
		if err != nil {
			out = model.Record{}
		}
	}()
	if s == nil || ctx == nil || q.Validate() != nil {
		return out, core.ErrInvalidArgument
	}
	q.Proof = q.Proof.Clone()
	if e := s.enter(ctx); e != nil {
		return out, e
	}
	defer s.leave()
	hash, e := s.d.Confirmations.HashConfirmation(q.Body)
	if e != nil {
		return out, e
	}
	principal, e := s.authenticate(ctx, q.Proof, q.Body.Ref, [32]byte(hash), model.ConfirmAction(q.Proof.Principal()))
	if e != nil {
		return out, e
	}
	check := func(c context.Context, tx storage.TxPorts) error {
		r, e := tx.Replacements().Get(c, q.Body.Ref)
		if e != nil {
			return e
		}
		expected, e := s.d.Confirmations.EncodeConfirmation(evm.ConfirmBody{Ref: r.Ref, Plan: r.Plan, NonceGeneration: r.Slot.Generation, JobVersion: 2, ValidUntil: r.ValidUntil})
		if e != nil {
			return e
		}
		actual, e := s.d.Confirmations.EncodeConfirmation(q.Body)
		if e != nil || !bytes.Equal(expected, actual) || q.Proof.Principal() != r.Request.Proof.Principal() {
			return core.ErrScopeMismatch
		}
		if r.State == model.Aborted || r.State == model.Settled || !s.d.Now().Before(r.ValidUntil) {
			return core.ErrInvalidTransition
		}
		return nil
	}
	if e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error { return check(tx.Context(), tx) }); e != nil {
		return out, e
	}
	id, e := identifier("variant-confirm-")
	if e != nil {
		return out, e
	}
	result, e := s.d.Replay.Execute(ctx, principal, identity.ReplayExecution{OperationID: core.OperationID(id), BodyType: q.Proof.Header().BodyType, BodyHash: identity.MessageDigest(hash)}, func(c context.Context, tx storage.TxPorts, op core.OperationRef) ([]byte, error) {
		if e := check(c, tx); e != nil {
			return nil, e
		}
		r, e := tx.Replacements().Confirm(c, q, op, s.d.Now().UTC())
		if e != nil {
			return nil, e
		}
		return json.Marshal(model.Receipt{Ref: r.Ref, PlanHash: r.PlanHash, Version: 3, State: model.Confirmed})
	})
	if e != nil {
		return out, e
	}
	var receipt model.Receipt
	if json.Unmarshal(result.Operation.Result, &receipt) != nil {
		return out, core.ErrStorageFailure
	}
	err = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		if e := check(tx.Context(), tx); e != nil {
			return e
		}
		var e error
		out, e = tx.Replacements().Get(tx.Context(), q.Body.Ref)
		if e != nil {
			return e
		}
		if out.Confirmation == nil || out.PlanHash != receipt.PlanHash {
			return core.ErrStorageFailure
		}
		return nil
	})
	return
}
func (s *Service) Abort(ctx context.Context, lease secret.InstanceUnlockLease, q model.AbortRequest) (out model.Record, err error) {
	defer func() {
		if recover() != nil {
			err = core.ErrAuthorizationUnavailable
		}
		if err != nil {
			out = model.Record{}
		}
	}()
	if s == nil || ctx == nil || q.Validate() != nil || lease.Validate() != nil || lease.InstanceID != q.Body.Ref.Wallet.InstanceID {
		return out, core.ErrInvalidArgument
	}
	q.Proof = q.Proof.Clone()
	if e := s.enter(ctx); e != nil {
		return out, e
	}
	defer s.leave()
	hash, e := s.d.Aborts.HashAbort(q.Body)
	if e != nil {
		return out, e
	}
	principal, e := s.authenticate(ctx, q.Proof, q.Body.Ref, [32]byte(hash), model.AbortAction(q.Proof.Principal()))
	if e != nil {
		return out, e
	}
	ss, e := s.begin(ctx, lease)
	if e != nil {
		return out, e
	}
	defer ss.close()
	id, e := identifier("variant-abort-")
	if e != nil {
		return out, e
	}
	result, e := s.d.Replay.Execute(ctx, principal, identity.ReplayExecution{OperationID: core.OperationID(id), BodyType: q.Proof.Header().BodyType, BodyHash: identity.MessageDigest(hash)}, func(c context.Context, tx storage.TxPorts, op core.OperationRef) ([]byte, error) {
		r, e := tx.Replacements().Abort(c, q, op, s.d.Now().UTC())
		if e != nil {
			return nil, e
		}
		proofHash, e := publicProofHash(s.d.Identity, *r.Abort)
		if e != nil {
			return nil, e
		}
		kind := audit.Cancelled
		if r.AbortReason == evm.AbortExpire {
			kind = audit.Expired
		}
		if _, e = s.fact(c, tx, ss, r.Ref, quota.EventID(r.Ref, "variant-abort"), kind, r.Version, proofHash, false); e != nil {
			return nil, e
		}
		return json.Marshal(r.Receipt())
	})
	if e != nil {
		return out, e
	}
	var receipt model.Receipt
	if json.Unmarshal(result.Operation.Result, &receipt) != nil {
		return out, core.ErrStorageFailure
	}
	err = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		var e error
		out, e = tx.Replacements().Get(tx.Context(), q.Body.Ref)
		if e != nil {
			return e
		}
		if out.Receipt() != receipt {
			return core.ErrStorageFailure
		}
		return nil
	})
	return
}
