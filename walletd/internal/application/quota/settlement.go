package quota

import (
	"context"
	"errors"
	audit "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/audit"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	secret "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

func verifiedFinality(query evm.EvidenceQuery, v evm.ChainEvidence) (out model.EVMFinalized, err error) {
	if v.Relation != evm.RelationOriginal || !model.SameTransaction(query.Plan, v.Transaction) {
		return out, core.ErrAuthorizationUnavailable
	}
	final, err := model.FinalEvidence(query, v)
	if err != nil {
		return out, err
	}
	if (query.Plan.OperationKind() == evm.ERC20Transfer && final.Success) != v.TokenTransferProven {
		return out, core.ErrAuthorizationUnavailable
	}
	return final, nil
}

// No evidence object is accepted from a caller. Resolve the original plan and
// ask the configured read-only verifier OUTSIDE the write transaction. RPC
// failures, pending/confirming states and local observations retain exposure.
func (s *Service) Settle(ctx context.Context, lease secret.InstanceUnlockLease, ref job.JobRef) (out model.SettlementRecord, err error) {
	defer func() {
		if recover() != nil {
			err = core.ErrAuthorizationUnavailable
		}
		if err != nil {
			out = model.SettlementRecord{}
		}
	}()
	if s == nil || ctx == nil || lease.Validate() != nil || ref.Validate() != nil || lease.InstanceID != ref.Wallet.InstanceID {
		return out, core.ErrInvalidArgument
	}
	if s.d.Evidence == nil {
		return out, core.ErrAuthorizationUnavailable
	}
	if e := s.enter(ctx); e != nil {
		return out, e
	}
	defer s.leave()
	var query evm.EvidenceQuery
	var gate model.GateRecord
	found := false
	err = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		old, e := tx.Quota().Settlement(c, ref)
		if e == nil {
			out = old
			found = true
			return nil
		}
		if !errors.Is(e, core.ErrNotFound) {
			return e
		}
		gate, e = tx.Quota().Exposure(c, ref)
		if e != nil {
			return e
		}
		p, e := tx.Transactions().GetPrepared(c, ref)
		if e != nil {
			return e
		}
		l, e := tx.Nonces().Get(c, evm.NonceLeaseRef{Wallet: ref.Wallet, RequestID: ref.RequestID})
		if e != nil {
			return e
		}
		query = evm.EvidenceQuery{Plan: p.Plan, ObservationStart: l.ObservedBlock.Number}
		return nil
	})
	if err != nil || found {
		return
	}
	evidence, e := s.d.Evidence.Verify(ctx, query)
	if e != nil {
		return out, e
	}
	final, e := verifiedFinality(query, evidence)
	if e != nil {
		return out, e
	}
	ss, e := s.begin(ctx, lease)
	if e != nil {
		return out, e
	}
	defer ss.close()
	err = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		old, e := tx.Quota().Settlement(c, ref)
		if e == nil {
			out = old
			return nil
		}
		if !errors.Is(e, core.ErrNotFound) {
			return e
		}
		current, e := tx.Quota().Exposure(c, ref)
		if e != nil {
			return e
		}
		if current.ExposureHash != gate.ExposureHash {
			return core.ErrVersionConflict
		}
		snap, e := verifiedSnapshot(c, tx, model.ScopeOf(ref))
		if e != nil {
			return e
		}
		now := s.d.Now().UTC()
		if !core.ValidTime(now) || now.Before(snap.Head.UpdatedAt) {
			return model.Unavailable
		}
		out = model.SettlementRecord{Version: 1, Ref: ref, PlanHash: gate.Exposure.Receipt.Request.PlanHash, ExposureHash: gate.ExposureHash, EVM: final, Sequence: snap.Head.Version + 1, AcceptedAt: now}
		hash, e := s.d.Settlements.HashSettlement(out)
		if e != nil {
			return e
		}
		if e = s.record(c, tx, ss, ref, audit.Settled, "settle", out.Sequence, [32]byte(hash), true); e != nil {
			return e
		}
		if e = tx.Quota().Settle(c, snap.Head, out); e != nil {
			return e
		}
		end := s.d.Now()
		if !core.ValidTime(end) || end.Before(now) {
			return model.Unavailable
		}
		return c.Err()
	})
	return
}
