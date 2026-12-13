//go:build linux || darwin

package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	audit "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/audit"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	quota "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/replacement"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	"time"
)

func verifyReplacementAbort(ctx context.Context, tx *sql.Tx, r model.Record, running bool) error {
	if r.Abort == nil || r.State != model.Aborted {
		return core.ErrStorageFailure
	}
	var expected int64
	var proof []byte
	var op, event string
	e := tx.QueryRowContext(ctx, "SELECT expected_version,proof_hash,operation_id,event_id FROM main.replacement_abort_records WHERE instance_id=? AND request_id=?", r.Ref.Wallet.InstanceID, r.Ref.RequestID).Scan(&expected, &proof, &op, &event)
	if e != nil || expected+1 != int64(r.Version) || op != string(r.AbortOperation.OperationID) || len(proof) != 32 || event != quota.EventID(r.Ref, "variant-abort") {
		return core.ErrStorageFailure
	}
	body := evm.AbortBody{Ref: r.Ref, PlanHash: r.PlanHash, Generation: r.Slot.Generation, JobVersion: core.StateVersion(expected), Reason: r.AbortReason}
	c, _ := canonical.NewEVMAbortCodec()
	h, e := c.HashAbort(body)
	if e != nil {
		return e
	}
	if e = verifyReplacementProof(ctx, tx, *r.Abort, r.Ref, [32]byte(h), model.AbortAction(r.Abort.Principal()), r.AbortOperation, r.AbortedAt, false, running); e != nil {
		return e
	}
	hash, e := replacementProofHash(*r.Abort)
	if e != nil || hash != [32]byte(proof) {
		return core.ErrStorageFailure
	}
	if r.AbortReason == evm.AbortExpire {
		until := r.ValidUntil
		entry, e := readQuotaEntry(ctx, tx, r.Ref)
		if e == nil && entry.ValidUntil.Before(until) {
			until = entry.ValidUntil
		} else if e != nil && !errors.Is(e, core.ErrNotFound) {
			return e
		}
		if r.AbortedAt.Before(until) {
			return core.ErrStorageFailure
		}
	}
	if !running {
		operation, e := readOperation(ctx, tx, r.AbortOperation)
		receipt, _ := json.Marshal(r.Receipt())
		if e != nil || string(operation.Result) != string(receipt) {
			return core.ErrStorageFailure
		}
		kind := audit.Cancelled
		if r.AbortReason == evm.AbortExpire {
			kind = audit.Expired
		}
		a, e := readAudit(ctx, tx, audit.Chain{Environment: r.Ref.Environment, Wallet: r.Ref.Wallet, Actor: core.RoleLocal}, event)
		if e != nil || a.Event.Fact != (audit.Fact{Kind: kind, SubjectID: r.Ref.RequestID, Version: r.Version, StateHash: hash}) {
			return core.ErrStorageFailure
		}
	}
	return nil
}
func readReplacementNonceRelease(ctx context.Context, tx *sql.Tx, s evm.NonceSlot) error {
	var trigger string
	var gen int64
	e := tx.QueryRowContext(ctx, "SELECT trigger_request_id,generation FROM main.replacement_nonce_releases WHERE instance_id=? AND anchor_request_id=?", s.Account.InstanceID, s.Lease.RequestID).Scan(&trigger, &gen)
	if e != nil || gen != int64(s.Generation) {
		return core.ErrStorageFailure
	}
	r, e := readReplacement(ctx, tx, job.JobRef{Environment: s.Account.Environment, Wallet: s.Lease.Wallet, RequestID: trigger})
	if e != nil || r.State != model.Aborted || r.Anchor != s.Lease || r.Slot.Generation != s.Generation || r.Slot.Account != s.Account {
		return core.ErrStorageFailure
	}
	n, _ := s.Nonce.Uint64()
	if r.Slot.Nonce != n {
		return core.ErrStorageFailure
	}
	group, e := readReplacementsForSlot(ctx, tx, r.Anchor, r.Slot.Generation)
	if e != nil {
		return e
	}
	for _, v := range group {
		if v.State != model.Aborted {
			return core.ErrStorageFailure
		}
	}
	return nil
}
func (r *replacementRepository) Abort(ctx context.Context, q model.AbortRequest, op core.OperationRef, now time.Time) (out model.Record, err error) {
	err = r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if q.Validate() != nil {
			return core.ErrInvalidArgument
		}
		current, e := readReplacement(ctx, tx, q.Body.Ref)
		if e != nil {
			return e
		}
		if q.Body.PlanHash != current.PlanHash || q.Body.Generation != current.Slot.Generation {
			return core.ErrScopeMismatch
		}
		c, _ := canonical.NewEVMAbortCodec()
		h, e := c.HashAbort(q.Body)
		if e != nil {
			return e
		}
		if e = verifyReplacementProof(ctx, tx, q.Proof, current.Ref, [32]byte(h), model.AbortAction(q.Proof.Principal()), op, now, true, true); e != nil {
			return e
		}
		if q.Proof.Agent != nil && (current.Request.Proof.Agent == nil || q.Proof.Agent.Message.AgentID != current.Request.Proof.Agent.Message.AgentID || q.Proof.Header().KeyID != current.Request.Proof.Header().KeyID || q.Proof.Header().CredentialVersion != current.Request.Proof.Header().CredentialVersion) {
			return core.ErrScopeMismatch
		}
		if current.State == model.Aborted {
			if q.Body.JobVersion+1 != current.Version || q.Body.Reason != current.AbortReason {
				return core.ErrIdempotencyConflict
			}
			out = current
			return nil
		}
		// Once A confirms, B may already have authorized or exposed this version.
		if current.Plan.Header().Binding.BackendID == wallet.MPCBackendID && current.State != model.Prepared {
			return core.ErrInvalidTransition
		}
		if current.State != model.Prepared && current.State != model.Confirmed && current.State != model.Authorized || q.Body.JobVersion != current.Version {
			return core.ErrInvalidTransition
		}
		entry, e := readQuotaEntry(ctx, tx, current.Ref)
		hasEntry := e == nil
		if e != nil && !errors.Is(e, core.ErrNotFound) {
			return e
		}
		until := current.ValidUntil
		if hasEntry {
			if entry.State != quota.Reserved {
				return core.ErrInvalidTransition
			}
			if entry.ValidUntil.Before(until) {
				until = entry.ValidUntil
			}
		}
		if q.Body.Reason == evm.AbortExpire && now.Before(until) {
			return core.ErrInvalidTransition
		}
		if hasEntry {
			if e = verifyQuotaEntryBinding(ctx, tx, entry); e != nil {
				return e
			}
		}
		next := current
		proof := q.Proof.Clone()
		next.Abort = &proof
		next.AbortReason = q.Body.Reason
		next.AbortOperation = op
		next.AbortedAt = now
		next.UpdatedAt = now
		next.Version++
		next.State = model.Aborted
		proofHash, e := replacementProofHash(proof)
		if e != nil {
			return e
		}
		var expected quota.Head
		var raw []byte
		if hasEntry {
			snap, e := readQuotaSnapshot(ctx, tx, quota.ScopeOf(current.Ref))
			if e != nil {
				return e
			}
			expected = snap.Head
			n := entry.Clone()
			n.State = quota.Released
			n.Version++
			n.UpdatedAt = now
			if e = entry.ValidateUpdate(n); e != nil {
				return e
			}
			raw, e = json.Marshal(n)
			if e != nil {
				return e
			}
		}
		if hasEntry {
			if e = writeQuotaHead(ctx, tx, expected, now, false); e != nil {
				return e
			}
			result, e := tx.ExecContext(ctx, "UPDATE main.quota_variant_entries SET state='RELEASED',version=2,encoded=? WHERE instance_id=? AND request_id=? AND state='RESERVED' AND version=1", raw, current.Ref.Wallet.InstanceID, current.Ref.RequestID)
			if e != nil || exactlyOne(result) != nil {
				return core.ErrStorageFailure
			}
		}
		if e = updateReplacement(ctx, tx, current, next); e != nil {
			return core.ErrStorageFailure
		}
		_, e = tx.ExecContext(ctx, "INSERT INTO main.replacement_abort_records(instance_id,request_id,expected_version,proof_hash,operation_id,event_id) VALUES(?,?,?,?,?,?)", current.Ref.Wallet.InstanceID, current.Ref.RequestID, int64(current.Version), proofHash[:], op.OperationID, quota.EventID(current.Ref, "variant-abort"))
		if e != nil {
			return core.ErrStorageFailure
		}
		// A repair root can be reclaimed only when every request in its generation
		// is reliably aborted and none ever crossed Gate. Ordinary replacement roots
		// still have the original legacy transaction and can never be freed here.
		var owns int
		e = tx.QueryRowContext(ctx, "SELECT count(*) FROM main.replacement_records WHERE instance_id=? AND request_id=?", current.Ref.Wallet.InstanceID, current.Anchor.RequestID).Scan(&owns)
		if e != nil {
			return core.ErrStorageFailure
		}
		if owns > 0 {
			var active int
			e = tx.QueryRowContext(ctx, "SELECT count(*) FROM main.replacement_records WHERE instance_id=? AND anchor_request_id=? AND generation=? AND state!='ABORTED'", current.Ref.Wallet.InstanceID, current.Anchor.RequestID, int64(current.Slot.Generation)).Scan(&active)
			if e != nil {
				return core.ErrStorageFailure
			}
			if active == 0 {
				n, _ := evm.NewNonce(current.Slot.Nonce)
				slot, e := readNonceSlot(ctx, tx, current.Slot.Account, n)
				if e != nil {
					return core.ErrStorageFailure
				}
				cursor, e := readNonceCursor(ctx, tx, current.Slot.Account)
				if e != nil {
					return core.ErrStorageFailure
				}
				if slot.Lease != current.Anchor || slot.Generation != current.Slot.Generation || slot.State != evm.NonceReserved || uint64(slot.Version) >= core.MaxVersion || uint64(cursor.Version) >= core.MaxVersion {
					return core.ErrStorageFailure
				}
				normalized, _ := slot.Account.Address.Hex()
				_, e = tx.ExecContext(ctx, "INSERT INTO main.replacement_nonce_releases(instance_id,anchor_request_id,trigger_request_id,generation) VALUES(?,?,?,?)", current.Ref.Wallet.InstanceID, current.Anchor.RequestID, current.Ref.RequestID, int64(current.Slot.Generation))
				if e != nil {
					return core.ErrStorageFailure
				}
				result, e := tx.ExecContext(ctx, "UPDATE main.nonce_slots SET state='REUSABLE',version=version+1 WHERE instance_id=? AND chain_namespace=? AND chain_id=? AND normalized_address=? AND nonce=? AND request_id=? AND generation=? AND version=? AND state='RESERVED'", slot.Account.InstanceID, slot.Account.Chain.Namespace, slot.Account.Chain.Reference, normalized, nonceInteger(current.Slot.Nonce), slot.Lease.RequestID, int64(slot.Generation), int64(slot.Version))
				if e != nil || exactlyOne(result) != nil {
					return core.ErrStorageFailure
				}
				result, e = tx.ExecContext(ctx, "UPDATE main.nonce_accounts_v2 SET version=version+1 WHERE instance_id=? AND chain_namespace=? AND chain_id=? AND normalized_address=? AND version=?", slot.Account.InstanceID, slot.Account.Chain.Namespace, slot.Account.Chain.Reference, normalized, int64(cursor.Version))
				if e != nil || exactlyOne(result) != nil {
					return core.ErrStorageFailure
				}
			}
		}
		out = next
		return nil
	})
	if err != nil {
		return model.Record{}, err
	}
	return
}
func verifyVariantFinalityRecord(ctx context.Context, tx *sql.Tx, e quota.Entry) error {
	ok, err := readFinalityResolution(ctx, tx, e)
	if err != nil {
		return err
	}
	if !ok {
		return core.ErrStorageFailure
	}
	return nil
}
