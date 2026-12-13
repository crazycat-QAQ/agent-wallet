//go:build linux || darwin

package sqlite

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/signing"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
)

func (r *quotaRepository) PendingMPC(c context.Context, id core.InstanceID, env, after string, limit int) (refs []job.JobRef, err error) {
	if limit < 1 || limit > 100 || !id.Valid() {
		return nil, core.ErrInvalidArgument
	}
	err = r.scope.use(c, func(ctx context.Context, tx *sql.Tx) error {
		rows, e := tx.QueryContext(ctx, "SELECT wallet_id,request_id FROM main.mpc_quota_entries WHERE instance_id=? AND request_id>? AND state IN ('RESERVED','EXPOSURE_LOCKED') ORDER BY request_id LIMIT ?", id, after, limit)
		if e != nil {
			return e
		}
		defer rows.Close()
		for rows.Next() {
			ref := job.JobRef{Wallet: core.WalletRef{InstanceID: id}, Environment: env}
			if e = rows.Scan(&ref.Wallet.WalletID, &ref.RequestID); e != nil {
				return e
			}
			refs = append(refs, ref)
		}
		return rows.Err()
	})
	return
}

func (r *quotaRepository) SaveMPCPlan(c context.Context, ref job.JobRef, plan evm.TransactionPlan, start uint64) error {
	return r.scope.use(c, func(ctx context.Context, tx *sql.Tx) error {
		codec, e := canonical.NewEVMPlanCodec()
		if e != nil {
			return e
		}
		hash, e := codec.HashPlan(plan)
		if e != nil {
			return e
		}
		entry, e := readQuotaEntry(ctx, tx, ref)
		if e != nil {
			return e
		}
		if hash != entry.Plan.Hash || plan.Parameters().FeeContract != entry.EVM.FeeContract {
			return core.ErrScopeMismatch
		}
		raw, e := codec.EncodePlan(plan)
		if e != nil {
			return e
		}
		_, e = tx.ExecContext(ctx, "INSERT INTO main.mpc_evidence_plans(instance_id,request_id,plan,observation_start) VALUES(?,?,?,?) ON CONFLICT(instance_id,request_id) DO NOTHING", ref.Wallet.InstanceID, ref.RequestID, raw, start)
		if e != nil {
			return e
		}
		var stored []byte
		if e = tx.QueryRowContext(ctx, "SELECT plan FROM main.mpc_evidence_plans WHERE instance_id=? AND request_id=?", ref.Wallet.InstanceID, ref.RequestID).Scan(&stored); e != nil {
			return e
		}
		if !bytes.Equal(raw, stored) {
			return core.ErrIdempotencyConflict
		}
		return nil
	})
}
func (r *quotaRepository) MPCPlan(c context.Context, ref job.JobRef) (out evm.EvidenceQuery, err error) {
	err = r.scope.use(c, func(ctx context.Context, tx *sql.Tx) error {
		var raw []byte
		if e := tx.QueryRowContext(ctx, "SELECT plan,observation_start FROM main.mpc_evidence_plans WHERE instance_id=? AND request_id=?", ref.Wallet.InstanceID, ref.RequestID).Scan(&raw, &out.ObservationStart); e != nil {
			return rowError(e)
		}
		codec, e := canonical.NewEVMPlanCodec()
		if e != nil {
			return e
		}
		out.Plan, e = codec.DecodePlan(raw)
		if e != nil {
			return e
		}
		entry, e := readQuotaEntry(ctx, tx, ref)
		if e != nil {
			return e
		}
		hash, e := codec.HashPlan(out.Plan)
		if e != nil || hash != entry.Plan.Hash || out.Plan.Parameters().FeeContract != entry.EVM.FeeContract {
			return core.ErrStorageFailure
		}
		return nil
	})
	return
}

func checkMPCResolution(ctx context.Context, tx *sql.Tx, entry quota.Entry, rec quota.MPCResolution) error {
	h, e := rec.Hash()
	if e != nil || rec.FeeContract != entry.EVM.FeeContract || rec.Ref != entry.Ref || rec.PlanHash != entry.Plan.Hash || !entry.UpdatedAt.Equal(rec.At) {
		return core.ErrStorageFailure
	}
	auth, e := readPeerRecord(ctx, tx, entry.Ref.Wallet.InstanceID, peering.SpendAuthorization, entry.Ref.RequestID)
	if e != nil || signing.MPCSessionForReceipt(auth.Proof.Message.Header.BodyHash) != rec.SessionID {
		return core.ErrStorageFailure
	}
	if rec.Final == nil {
		if entry.State != quota.Released {
			return core.ErrStorageFailure
		}
		var exists bool
		gateID := quota.EventID(entry.Ref, "gate")
		if e = tx.QueryRowContext(ctx, `SELECT EXISTS(
          SELECT 1 FROM main.mpc_signing_gate_records WHERE instance_id=?1 AND request_id=?2
          UNION ALL SELECT 1 FROM main.mpc_exposure_receipts WHERE instance_id=?1 AND request_id=?2
          UNION ALL SELECT 1 FROM main.signed_critical_records WHERE instance_id=?1 AND event_id=?3
          UNION ALL SELECT 1 FROM main.signed_audit_events WHERE instance_id=?1 AND event_id=?3
          UNION ALL SELECT 1 FROM main.peer_records WHERE instance_id=?1 AND record_id=?2 AND kind=?4
        )`, entry.Ref.Wallet.InstanceID, entry.Ref.RequestID, gateID, peering.ResultDelivery).Scan(&exists); e != nil {
			return e
		}
		if exists {
			return core.ErrInvalidTransition
		}
		session, e := readMPC(ctx, tx, rec.SessionID)
		if errors.Is(e, core.ErrNotFound) {
			if rec.At.Before(entry.ValidUntil) {
				// Frozen B denies every old ordinary opening for this wallet. Validate the
				// permanent recovery fence inside the same writer transaction as release.
				var fenced bool
				e = tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM device_recoveries r JOIN wallet_metadata w ON w.instance_id=r.instance_id AND w.wallet_id=r.wallet_id WHERE r.instance_id=? AND r.wallet_id=? AND w.state='RECOVERY_LOCKED')", entry.Ref.Wallet.InstanceID, entry.Ref.Wallet.WalletID).Scan(&fenced)
				if e != nil {
					return e
				}
				if !fenced || entry.Source == quota.SourceRecoveryCancel {
					return core.ErrInvalidTransition
				}
			}
		} else if e != nil {
			return e
		} else if session.Record.State != m.Unknown && session.Record.State != m.Aborted {
			return core.ErrInvalidTransition
		}
	} else {
		gate, e := readGateRecord(ctx, tx, entry.Ref)
		if e != nil {
			return e
		}
		v := rec.Final
		if gate.ExposureHash != rec.ExposureHash || entry.State != quota.Settled || entry.Settlement == nil || entry.Settlement.EvidenceHash != h || !entry.Settlement.FinalizedAt.Equal(rec.At) {
			return core.ErrStorageFailure
		}
		if rec.Winner != "" {
			if !entry.Settlement.Superseded || entry.Settlement.Success || !entry.Settlement.ActualGas.IsZero() {
				return core.ErrStorageFailure
			}
			ref := entry.Ref
			ref.RequestID = rec.Winner
			winner, e := readQuotaEntry(ctx, tx, ref)
			if e != nil || winner.State != quota.Settled || !winner.Slot.SameNonce(entry.Slot) || winner.Settlement.Superseded {
				return core.ErrStorageFailure
			}
			var raw []byte
			if e = tx.QueryRowContext(ctx, "SELECT record FROM main.mpc_quota_resolutions WHERE instance_id=? AND request_id=?", ref.Wallet.InstanceID, ref.RequestID).Scan(&raw); e != nil {
				return e
			}
			var proof quota.MPCResolution
			if json.Unmarshal(raw, &proof) != nil || proof.Winner != "" || proof.Final == nil || *proof.Final != *v {
				return core.ErrStorageFailure
			}
			return checkWinnerAndLoser(ctx, tx, winner, proof, entry, rec, h)
		}
		if entry.Settlement.Superseded || entry.Settlement.ActualGas != v.ActualGas || entry.Settlement.Cancellation != rec.Cancel || entry.Settlement.Success != v.Success {
			return core.ErrStorageFailure
		}
		if !rec.Cancel {
			record := quota.SettlementRecord{Version: 1, Ref: entry.Ref, PlanHash: entry.Plan.Hash, ExposureHash: gate.ExposureHash, EVM: *v, Sequence: rec.Sequence, AcceptedAt: rec.At}
			if e = validateSettlementAllocation(record, gate); e != nil {
				return e
			}
		}
	}
	tag, kind := rec.Event()
	_, e = quotaGateJournal(ctx, tx, entry.Ref, core.RolePolicy, kind, tag, rec.Sequence, h)
	return e
}
func verifyMPCResolution(ctx context.Context, tx *sql.Tx, entry quota.Entry) error {
	var raw []byte
	if e := tx.QueryRowContext(ctx, "SELECT record FROM main.mpc_quota_resolutions WHERE instance_id=? AND request_id=?", entry.Ref.Wallet.InstanceID, entry.Ref.RequestID).Scan(&raw); e != nil {
		return rowError(e)
	}
	var rec quota.MPCResolution
	if json.Unmarshal(raw, &rec) != nil {
		return core.ErrStorageFailure
	}
	return checkMPCResolution(ctx, tx, entry, rec)
}
func (r *quotaRepository) ResolveMPC(c context.Context, head quota.Head, rec quota.MPCResolution) error {
	return r.scope.use(c, func(ctx context.Context, tx *sql.Tx) error {
		if rec.Final == nil {
			// Recheck inside the writer. The guard may have latched since the scan.
			if err := r.scope.checkSigning(core.RolePolicy); err != nil {
				return err
			}
		}
		hash, e := rec.Hash()
		if e != nil {
			return e
		}
		entry, e := readQuotaEntry(ctx, tx, rec.Ref)
		if e != nil {
			return e
		}
		snap, e := readQuotaSnapshot(ctx, tx, quota.ScopeOf(rec.Ref))
		if e != nil {
			return e
		}
		if !sameQuotaHead(snap.Head, head) || head.Version+1 != rec.Sequence || rec.At.Before(head.UpdatedAt) {
			return core.ErrVersionConflict
		}
		if e = verifyMPCQuota(ctx, tx, entry); e != nil {
			return e
		}
		next := entry.Clone()
		next.Version++
		next.UpdatedAt = rec.At
		next.State = quota.Released
		if rec.Final != nil {
			next.State = quota.Settled
			next.Settlement = &quota.Settlement{EvidenceHash: hash, Cancellation: rec.Cancel, Success: rec.Final.Success, ActualGas: rec.Final.ActualGas, FinalizedAt: rec.At}
		}
		if rec.Winner != "" {
			next.Settlement.Superseded = true
			next.Settlement.Success = false
			next.Settlement.ActualGas = quota.Zero()
		}
		if e = entry.ValidateUpdate(next); e != nil {
			return e
		}
		if e = writeQuotaHead(ctx, tx, head, rec.At, false); e != nil {
			return e
		}
		data, e := json.Marshal(next)
		if e != nil {
			return e
		}
		res, e := tx.ExecContext(ctx, "UPDATE main.mpc_quota_entries SET state=?,version=?,encoded=? WHERE instance_id=? AND request_id=? AND version=? AND state=?", next.State, next.Version, data, rec.Ref.Wallet.InstanceID, rec.Ref.RequestID, entry.Version, entry.State)
		if e != nil {
			return e
		}
		if e = exactlyOne(res); e != nil {
			return e
		}
		if e = checkMPCResolution(ctx, tx, next, rec); e != nil {
			return e
		}
		data, e = json.Marshal(rec)
		if e != nil {
			return e
		}
		tag, _ := rec.Event()
		_, e = tx.ExecContext(ctx, "INSERT INTO main.mpc_quota_resolutions(instance_id,request_id,session_id,event_id,record) VALUES(?,?,?,?,?)", rec.Ref.Wallet.InstanceID, rec.Ref.RequestID, rec.SessionID, quota.EventID(rec.Ref, tag), data)
		if e != nil {
			return e
		}
		_, e = tx.ExecContext(ctx, "UPDATE main.mpc_sessions SET closed_quota=session_id WHERE session_id=? AND instance_id=?", rec.SessionID, rec.Ref.Wallet.InstanceID)

		return e
	})
}

func checkWinnerAndLoser(c context.Context, tx *sql.Tx, winner quota.Entry, proof quota.MPCResolution, loser quota.Entry, rec quota.MPCResolution, h [32]byte) error {
	if e := checkMPCResolution(c, tx, winner, proof); e != nil {
		return e
	}
	tag, kind := rec.Event()
	_, e := quotaGateJournal(c, tx, loser.Ref, core.RolePolicy, kind, tag, rec.Sequence, h)
	return e
}

func (r *quotaRepository) MPCResolution(c context.Context, ref job.JobRef) (out quota.MPCResolution, err error) {
	err = r.scope.use(c, func(ctx context.Context, tx *sql.Tx) error {
		entry, e := readQuotaEntry(ctx, tx, ref)
		if e != nil {
			return e
		}
		var raw []byte
		if e = tx.QueryRowContext(ctx, "SELECT record FROM main.mpc_quota_resolutions WHERE instance_id=? AND request_id=?", ref.Wallet.InstanceID, ref.RequestID).Scan(&raw); e != nil {
			return rowError(e)
		}
		if json.Unmarshal(raw, &out) != nil {
			return core.ErrStorageFailure
		}
		return checkMPCResolution(ctx, tx, entry, out)
	})
	return
}
func (r *mpcStore) CloseFromPolicy(c context.Context, w core.WalletRef, id, sid string) error {
	return r.scope.use(c, func(ctx context.Context, tx *sql.Tx) error {
		att, e := readPeerRecord(ctx, tx, w.InstanceID, peering.QuotaDecision, id)
		if e != nil {
			return e
		}
		var saved struct{ Resolution quota.MPCResolution }
		if json.Unmarshal(att.Body.Payload, &saved) != nil {
			return core.ErrStorageFailure
		}
		v := saved.Resolution
		h, e := v.Hash()
		if e != nil || v.SessionID != sid || v.Ref.RequestID != id || v.Ref.Wallet.WalletID != w.WalletID || v.Ref.Wallet.InstanceID == w.InstanceID || att.Body.SourceHash != h || (att.Body.State == "RELEASED") != (v.Final == nil) {
			return core.ErrScopeMismatch
		}
		row, e := readMPC(ctx, tx, sid)
		if e == nil {
			d := row.Record.Descriptor
			if d.Local.Device.Instance != w.InstanceID || d.Policy.Device.Instance != v.Ref.Wallet.InstanceID || d.Scope.Operation.Kind != m.Sign || d.Scope.Operation.RequestID != id || d.Scope.Operation.PlanHash != v.PlanHash {
				return core.ErrScopeMismatch
			}
		} else if !errors.Is(e, core.ErrNotFound) {
			return e
		}
		if v.Final == nil {
			if _, e = readCommitment(ctx, tx, w, id); !errors.Is(e, core.ErrNotFound) {
				if e != nil {
					return e
				}
				return core.ErrInvalidTransition
			}
		}
		_, e = tx.ExecContext(ctx, "INSERT INTO mpc_remote_quota_closures(session_id,instance_id,request_id,kind,outcome) VALUES(?,?,?,'SIGN_QUOTA_DECISION',?) ON CONFLICT(session_id) DO NOTHING", sid, w.InstanceID, id, att.Body.State)
		if e != nil {
			return e
		}
		_, e = tx.ExecContext(ctx, "UPDATE mpc_sessions SET peer_quota=session_id WHERE session_id=? AND instance_id=?", sid, w.InstanceID)
		if e != nil {
			return e
		}
		return mirrorNonceOutcome(ctx, tx, job.JobRef{Environment: v.Ref.Environment, Wallet: w, RequestID: id}, v)
	})
}

func (r *quotaRepository) PendingLocal(ctx context.Context, id core.InstanceID, env, after string, limit int) (refs []job.JobRef, err error) {
	if !id.Valid() || limit < 1 || limit > 100 {
		return nil, core.ErrInvalidArgument
	}
	err = r.scope.use(ctx, func(c context.Context, tx *sql.Tx) error {
		parent, e := requireInstance(c, tx, id)
		if e != nil {
			return e
		}
		if parent.NodeRole != core.RoleLocal || parent.Environment != env {
			return core.ErrScopeMismatch
		}
		rows, e := tx.QueryContext(c, `SELECT wallet_id,request_id FROM (
 SELECT wallet_id,request_id FROM quota_entries WHERE instance_id=?1 AND state='EXPOSURE_LOCKED' AND request_id>?2
 UNION ALL SELECT wallet_id,request_id FROM quota_variant_entries WHERE instance_id=?1 AND state='EXPOSURE_LOCKED' AND request_id>?2
 ) ORDER BY request_id LIMIT ?3`, id, after, limit)
		if e != nil {
			return e
		}
		defer rows.Close()
		for rows.Next() {
			v := job.JobRef{Environment: env, Wallet: core.WalletRef{InstanceID: id}}
			if e = rows.Scan(&v.Wallet.WalletID, &v.RequestID); e != nil {
				return e
			}
			refs = append(refs, v)
		}
		return rows.Err()
	})
	return
}
