//go:build linux || darwin

package sqlite

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	audit "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/audit"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	quota "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
)

func validateSettlementAllocation(r quota.SettlementRecord, g quota.GateRecord) error {
	e := g.Exposure.Receipt.Reservation
	if !r.EVM.ValidFees() || r.EVM.FeeContract != e.EVM.FeeContract || r.Validate() != nil || r.Ref != e.Ref || r.PlanHash != e.Plan.Hash || r.ExposureHash != g.ExposureHash || r.AcceptedAt.Before(g.Exposure.Receipt.LockedAt) || e.EVM.FeeContract != evm.AdditiveEstimateV1 && quota.Compare(r.EVM.ActualGas, e.EVM.MaximumGasCost) > 0 {
		return core.ErrInvalidArgument
	}
	value := quota.Zero()
	if r.EVM.Success {
		value = e.EVM.NativeValue
	}
	if value != r.EVM.OuterValueSpent {
		return core.ErrInvalidArgument
	}
	if r.EVM.Success && e.EVM.Operation == evm.ERC20Transfer && !r.EVM.TokenTransferProven || e.EVM.Operation != evm.ERC20Transfer && r.EVM.TokenTransferProven {
		return core.ErrInvalidArgument
	}
	return nil
}
func readQuotaSettlement(ctx context.Context, tx *sql.Tx, ref job.JobRef) (out quota.SettlementRecord, err error) {
	var event string
	var raw, hash []byte
	e := tx.QueryRowContext(ctx, "SELECT event_id,record_hash,encoded FROM main.quota_settlements WHERE instance_id=? AND request_id=?", ref.Wallet.InstanceID, ref.RequestID).Scan(&event, &hash, &raw)
	if e != nil {
		return out, rowError(e)
	}
	codec, _ := canonical.NewSettlementCodec()
	out, e = codec.DecodeSettlement(raw)
	if e != nil || out.Ref != ref || len(hash) != 32 || event != quota.EventID(ref, "settle") {
		return quota.SettlementRecord{}, core.ErrStorageFailure
	}
	h, e := codec.HashSettlement(out)
	if e != nil || !bytes.Equal(hash, h[:]) {
		return quota.SettlementRecord{}, core.ErrStorageFailure
	}
	g, e := readGateRecord(ctx, tx, ref)
	if e != nil || validateSettlementAllocation(out, g) != nil {
		return quota.SettlementRecord{}, core.ErrStorageFailure
	}
	entry, e := readQuotaEntry(ctx, tx, ref)
	if e != nil || entry.State != quota.Settled || entry.Settlement == nil || entry.Settlement.EvidenceHash != [32]byte(h) || entry.Settlement.Success != out.EVM.Success || entry.Settlement.ActualGas != out.EVM.ActualGas || !entry.Settlement.FinalizedAt.Equal(out.AcceptedAt) || !entry.UpdatedAt.Equal(out.AcceptedAt) {
		return quota.SettlementRecord{}, core.ErrStorageFailure
	}
	if _, e = quotaGateJournal(ctx, tx, ref, core.RoleLocal, audit.Settled, "settle", out.Sequence, [32]byte(h)); e != nil {
		return quota.SettlementRecord{}, e
	}
	return out, nil
}
func (r *quotaRepository) Settlement(ctx context.Context, ref job.JobRef) (out quota.SettlementRecord, err error) {
	err = r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if e := quotaAuthority(ctx, tx, quota.ScopeOf(ref)); e != nil {
			return e
		}
		var e error
		out, e = readQuotaSettlement(ctx, tx, ref)
		return e
	})
	if err != nil {
		return quota.SettlementRecord{}, err
	}
	return
}
func (r *quotaRepository) Settle(ctx context.Context, expected quota.Head, record quota.SettlementRecord) error {
	return r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if expected.Validate() != nil || record.Validate() != nil || expected.Scope != quota.ScopeOf(record.Ref) {
			return core.ErrInvalidArgument
		}
		codec, _ := canonical.NewSettlementCodec()
		raw, e := codec.EncodeSettlement(record)
		if e != nil {
			return e
		}
		hash, e := codec.HashSettlement(record)
		if e != nil {
			return e
		}
		old, e := readQuotaSettlement(ctx, tx, record.Ref)
		if e == nil {
			b, x := codec.EncodeSettlement(old)
			if x != nil || !bytes.Equal(raw, b) {
				return core.ErrIdempotencyConflict
			}
			return nil
		}
		if !errors.Is(e, core.ErrNotFound) {
			return e
		}
		snap, e := readQuotaSnapshot(ctx, tx, expected.Scope)
		if e != nil {
			return e
		}
		if !sameQuotaHead(expected, snap.Head) || record.Sequence != expected.Version+1 {
			return core.ErrVersionConflict
		}
		g, e := readGateRecord(ctx, tx, record.Ref)
		if e != nil {
			return e
		}
		if e = validateSettlementAllocation(record, g); e != nil {
			return e
		}
		entry, e := readQuotaEntry(ctx, tx, record.Ref)
		if e != nil {
			return e
		}
		if entry.State != quota.Exposed {
			return core.ErrInvalidTransition
		}
		if _, e = quotaGateJournal(ctx, tx, record.Ref, core.RoleLocal, audit.Settled, "settle", record.Sequence, [32]byte(hash)); e != nil {
			return e
		}
		next := entry.Clone()
		next.State = quota.Settled
		next.Version++
		next.UpdatedAt = record.AcceptedAt
		next.Settlement = &quota.Settlement{EvidenceHash: [32]byte(hash), Success: record.EVM.Success, ActualGas: record.EVM.ActualGas, FinalizedAt: record.AcceptedAt}
		encoded, e := json.Marshal(next)
		if e != nil || entry.ValidateUpdate(next) != nil {
			return core.ErrStorageFailure
		}
		if e = writeQuotaHead(ctx, tx, expected, record.AcceptedAt, false); e != nil {
			return e
		}
		result, e := tx.ExecContext(ctx, "UPDATE main.quota_entries SET state=?,version=?,encoded=? WHERE instance_id=? AND request_id=? AND state=? AND version=?", next.State, int64(next.Version), encoded, record.Ref.Wallet.InstanceID, record.Ref.RequestID, entry.State, int64(entry.Version))
		if e != nil || exactlyOne(result) != nil {
			return core.ErrStorageFailure
		}
		_, e = tx.ExecContext(ctx, "INSERT INTO main.quota_settlements(instance_id,request_id,event_id,record_hash,encoded) VALUES(?,?,?,?,?)", record.Ref.Wallet.InstanceID, record.Ref.RequestID, quota.EventID(record.Ref, "settle"), hash[:], raw)
		if e != nil {
			return core.ErrStorageFailure
		}
		return nil
	})
}
