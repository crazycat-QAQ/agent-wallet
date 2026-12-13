//go:build linux || darwin

package sqlite

import (
	"context"
	"database/sql"
	"errors"
	cc "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/reconciliation"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
)

func readMPCObservation(c context.Context, tx *sql.Tx, ref job.JobRef) (reconciliation.Observation, error) {
	var raw []byte
	var zero reconciliation.Observation
	if e := tx.QueryRowContext(c, "SELECT observation FROM mpc_chain_observations WHERE instance_id=? AND request_id=?", ref.Wallet.InstanceID, ref.RequestID).Scan(&raw); e != nil {
		return zero, rowError(e)
	}
	codec, e := cc.NewReconciliationCodec()
	if e != nil {
		return zero, e
	}
	v, e := codec.DecodeObservation(raw)
	if e != nil || v.Anchor.Wallet != ref.Wallet || v.Anchor.RequestID != ref.RequestID || v.Slot.Account.Environment != ref.Environment {
		return zero, core.ErrStorageFailure
	}
	return v, nil
}
func (r *quotaRepository) MPCObservation(ctx context.Context, ref job.JobRef) (out reconciliation.Observation, err error) {
	err = r.scope.use(ctx, func(c context.Context, tx *sql.Tx) error {
		var e error
		out, e = readMPCObservation(c, tx, ref)
		return e
	})
	return
}
func (r *quotaRepository) ObserveMPC(ctx context.Context, ref job.JobRef, v reconciliation.Observation) error {
	return r.scope.use(ctx, func(c context.Context, tx *sql.Tx) error {
		if v.Validate() != nil || v.Anchor.Wallet != ref.Wallet || v.Anchor.RequestID != ref.RequestID || v.State != evm.EvidenceUnknown && v.State != evm.EvidencePending && v.State != evm.EvidenceConfirming {
			return core.ErrInvalidArgument
		}
		entry, e := readQuotaEntry(c, tx, ref)
		if e != nil {
			return e
		}
		if entry.State != quota.Exposed || entry.Slot != v.Slot {
			return core.ErrVersionConflict
		}
		old, e := readMPCObservation(c, tx, ref)
		// Keep the finalized contradiction available across transient RPC failures.
		if e == nil && old.Slot == v.Slot && old.FeeConflict.Valid() && v.State == evm.EvidenceUnknown && v.FeeConflict == (evm.HistoricalFeeConflict{}) {
			return nil
		}
		if e == nil && v.ObservedAt.Before(old.ObservedAt) {
			return core.ErrVersionConflict
		}
		if e != nil && !errors.Is(e, core.ErrNotFound) {
			return e
		}
		codec, e := cc.NewReconciliationCodec()
		if e != nil {
			return e
		}
		raw, e := codec.EncodeObservation(v)
		if e != nil {
			return e
		}
		_, e = tx.ExecContext(c, "INSERT INTO mpc_chain_observations VALUES(?,?,?) ON CONFLICT(instance_id,request_id) DO UPDATE SET observation=excluded.observation", ref.Wallet.InstanceID, ref.RequestID, raw)
		return e
	})
}
