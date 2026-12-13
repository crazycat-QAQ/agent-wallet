//go:build linux || darwin

package sqlite

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	crypt "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/identity"
	audit "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/audit"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	quota "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
)

func quotaGateJournal(ctx context.Context, tx *sql.Tx, ref job.JobRef, actor core.NodeRole, kind audit.Kind, event string, version core.StateVersion, hash [32]byte) ([32]byte, error) {
	c := audit.Chain{Environment: ref.Environment, Wallet: ref.Wallet, Actor: actor}
	id := quota.EventID(ref, event)
	a, e := readAudit(ctx, tx, c, id)
	if e != nil {
		return [32]byte{}, e
	}
	if a.Event.Fact != (audit.Fact{Kind: kind, SubjectID: ref.RequestID, Version: version, StateHash: hash}) {
		return [32]byte{}, core.ErrStorageFailure
	}
	j, e := readLinkedJournal(ctx, tx, c, id, &a)
	if e != nil {
		return [32]byte{}, e
	}
	codec, _ := canonical.NewCriticalCodec()
	h, e := codec.HashSignedCritical(j)
	return [32]byte(h), e
}
func readGateRecord(ctx context.Context, tx *sql.Tx, ref job.JobRef) (out quota.GateRecord, err error) {
	var wallet, attempt, event string
	var receiptHash, raw, gateHash, journalHash []byte
	var version int64
	e := tx.QueryRowContext(ctx, "SELECT e.wallet_id,e.attempt_id,e.receipt_hash,e.encoded,g.event_id,g.exposure_hash,g.journal_hash,g.version FROM main.exposure_receipts e JOIN main.signing_gate_records g ON e.instance_id=g.instance_id AND e.request_id=g.request_id AND e.attempt_id=g.attempt_id WHERE e.instance_id=? AND e.request_id=? UNION ALL SELECT e.wallet_id,e.attempt_id,e.receipt_hash,e.encoded,g.event_id,g.exposure_hash,g.journal_hash,g.version FROM main.mpc_exposure_receipts e JOIN main.mpc_signing_gate_records g ON e.instance_id=g.instance_id AND e.request_id=g.request_id AND e.attempt_id=g.attempt_id WHERE e.instance_id=? AND e.request_id=?", ref.Wallet.InstanceID, ref.RequestID, ref.Wallet.InstanceID, ref.RequestID).Scan(&wallet, &attempt, &receiptHash, &raw, &event, &gateHash, &journalHash, &version)
	if errors.Is(e, sql.ErrNoRows) {
		var n int
		if x := tx.QueryRowContext(ctx, "SELECT (SELECT count(*) FROM main.exposure_receipts WHERE instance_id=? AND request_id=?)+(SELECT count(*) FROM main.signing_gate_records WHERE instance_id=? AND request_id=?)+(SELECT count(*) FROM main.mpc_exposure_receipts WHERE instance_id=? AND request_id=?)+(SELECT count(*) FROM main.mpc_signing_gate_records WHERE instance_id=? AND request_id=?)", ref.Wallet.InstanceID, ref.RequestID, ref.Wallet.InstanceID, ref.RequestID, ref.Wallet.InstanceID, ref.RequestID, ref.Wallet.InstanceID, ref.RequestID).Scan(&n); x != nil || n != 0 {
			return out, core.ErrStorageFailure
		}
		return out, core.ErrNotFound
	}
	if e != nil {
		return out, e
	}
	codec, _ := canonical.NewExposureCodec()
	out.Exposure, e = codec.DecodeSignedExposure(raw)
	if e != nil || wallet != string(ref.Wallet.WalletID) || out.Exposure.Receipt.Request.Ref != ref || out.Exposure.Receipt.Request.SigningAttemptID != attempt || event != quota.EventID(ref, "gate") || len(receiptHash) != 32 || len(gateHash) != 32 || len(journalHash) != 32 || version != 1 {
		return quota.GateRecord{}, core.ErrStorageFailure
	}
	h, e := codec.HashSignedExposure(out.Exposure)
	if e != nil || !bytes.Equal(receiptHash, h[:]) || !bytes.Equal(gateHash, h[:]) {
		return quota.GateRecord{}, core.ErrStorageFailure
	}
	out.ExposureHash = h
	copy(out.JournalHash[:], journalHash)
	out.Version = 1
	r := out.Exposure.Receipt
	q := r.Request
	if q.Mode == core.WalletMPC2of2 {
		if e = verifyMPCGate(ctx, tx, out); e != nil {
			return quota.GateRecord{}, e
		}
		return out, nil
	}
	chain := audit.Chain{Environment: ref.Environment, Wallet: ref.Wallet, Actor: r.Authority.Actor}
	key, e := criticalAuthority(ctx, tx, chain, r.Authority.DeviceID, r.Authority.Version, false)
	if e != nil {
		return quota.GateRecord{}, e
	}
	sig, _ := crypt.NewExposureSignatures(codec)
	if sig.VerifyExposure(ctx, key, out.Exposure) != nil {
		return quota.GateRecord{}, core.ErrStorageFailure
	}
	auth, e := readAuthorization(ctx, tx, ref, false)
	if e != nil {
		return quota.GateRecord{}, e
	}
	ac, _ := canonical.NewAuthorizationCodec()
	ah, e := ac.HashSignedAuthorization(auth)
	if e != nil || ah != q.AuthorizationHash || !quota.SameReservation(r.Reservation, auth.Receipt.Reservation) || r.Authority != auth.Receipt.Authority {
		return quota.GateRecord{}, core.ErrStorageFailure
	}
	v, e := readQuotaEntry(ctx, tx, ref)
	if e != nil || v.State != quota.Exposed && v.State != quota.Settled || !quota.SameReservation(v, r.Reservation) || v.State == quota.Exposed && !v.UpdatedAt.Equal(r.LockedAt) {
		return quota.GateRecord{}, core.ErrStorageFailure
	}
	current, e := readTransactionJob(ctx, tx, ref)
	if e != nil || current.Plan.Hash != q.PlanHash || current.Attempt != (job.SigningAttempt{ID: q.SigningAttemptID, AuthorizationReceiptID: q.ReservationID, ReservationID: q.ReservationID}) || current.Version < 4 {
		return quota.GateRecord{}, core.ErrStorageFailure
	}
	jh, e := quotaGateJournal(ctx, tx, ref, r.Authority.Actor, audit.ExposureLocked, "gate", r.Sequence, [32]byte(h))
	if e != nil || jh != out.JournalHash {
		return quota.GateRecord{}, core.ErrStorageFailure
	}
	if out.Validate() != nil {
		return quota.GateRecord{}, core.ErrStorageFailure
	}
	return out, nil
}
func (r *quotaRepository) Exposure(ctx context.Context, ref job.JobRef) (out quota.GateRecord, err error) {
	err = r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if e := quotaAuthority(ctx, tx, quota.ScopeOf(ref)); e != nil {
			return e
		}
		var e error
		out, e = readGateRecord(ctx, tx, ref)
		return e
	})
	if err != nil {
		return quota.GateRecord{}, err
	}
	return
}
func (r *quotaRepository) LockExposure(ctx context.Context, expected quota.Head, signed quota.SignedExposure) (out quota.GateRecord, err error) {
	err = r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if err := r.scope.checkSigning(core.RoleLocal); err != nil {
			return err
		}
		if signed.Validate() != nil || expected.Validate() != nil {
			return core.ErrInvalidArgument
		}
		receipt := signed.Receipt
		q := receipt.Request
		now := receipt.LockedAt
		if q.Mode != core.WalletLocalHD || q.MPC != nil {
			return core.ErrSigningUnavailable
		}
		if expected.Scope != quota.ScopeOf(q.Ref) || receipt.Sequence != expected.Version+1 {
			return core.ErrScopeMismatch
		}
		if _, e := readGateRecord(ctx, tx, q.Ref); e == nil {
			return core.ErrSigningUncertain
		} else if !errors.Is(e, core.ErrNotFound) {
			return e
		}
		snap, e := readQuotaSnapshot(ctx, tx, expected.Scope)
		if e != nil {
			return e
		}
		if !sameQuotaHead(expected, snap.Head) {
			return core.ErrVersionConflict
		}
		for _, v := range snap.Entries {
			if e = verifyQuotaEntryBinding(ctx, tx, v); e != nil {
				return e
			}
		}
		auth, e := readAuthorization(ctx, tx, q.Ref, true)
		if e != nil {
			return e
		}
		ac, _ := canonical.NewAuthorizationCodec()
		ah, e := ac.HashSignedAuthorization(auth)
		if e != nil || ah != q.AuthorizationHash || !quota.SameReservation(receipt.Reservation, auth.Receipt.Reservation) || receipt.Authority != auth.Receipt.Authority {
			return core.ErrSigningInputMismatch
		}
		entry, e := readQuotaEntry(ctx, tx, q.Ref)
		if e != nil {
			return e
		}
		if entry.State != quota.Reserved || !now.Before(entry.ValidUntil) {
			return core.ErrInvalidTransition
		}
		current, e := readTransactionJob(ctx, tx, q.Ref)
		if e != nil {
			return e
		}
		if current.State != job.AgentConfirmed || current.Version != auth.Receipt.JobVersion || current.Plan != entry.Plan || current.ConfirmationProofHash != entry.ProofHash || current.Agent != auth.Receipt.Agent || current.Attempt != (job.SigningAttempt{}) {
			return core.ErrInvalidTransition
		}
		p, e := readCurrentPolicy(ctx, tx, q.Ref.Wallet)
		if e != nil {
			return e
		}
		f := p.Signed.Manifest.Fields()
		if p.Hash != entry.PolicyHash || p.Head().Version != entry.PolicyVersion || now.UnixMilli() >= int64(f.ExpiresAt) || now.UnixMilli() < int64(f.NotBefore) {
			return core.ErrAuthorizationDenied
		}
		if _, e = quota.Assess(f.Rules, snap, auth.Receipt.Reservation, now, true); e != nil {
			return e
		}
		i, e := requireInstance(ctx, tx, q.Ref.Wallet.InstanceID)
		if e != nil {
			return e
		}
		w, e := readWallet(ctx, tx, q.Ref.Wallet, i)
		if e != nil || w.State != core.WalletActive || w.Version != auth.Receipt.WalletVersion {
			return core.ErrAuthorizationDenied
		}
		agent, e := getAgent(ctx, tx, current.Agent.Credential)
		if e != nil || agent.Status != identity.CredentialActive || agent.Version != auth.Receipt.AgentRecordVersion || !f.Agent.MatchesCredential(agent) {
			return core.ErrAuthorizationDenied
		}
		prepared, e := readPrepared(ctx, tx, q.Ref)
		if e != nil {
			return e
		}
		if !prepared.ValidUntil.IsZero() && !now.Before(prepared.ValidUntil) {
			return core.ErrInvalidTransition
		}
		lease, e := readNonceLease(ctx, tx, evm.NonceLeaseRef{Wallet: q.Ref.Wallet, RequestID: q.Ref.RequestID})
		if e != nil {
			return e
		}
		slot, e := readNonceSlot(ctx, tx, lease.Account, lease.Nonce)
		if e != nil || slot.State != evm.NonceReserved || slot.Lease != lease.Ref || slot.Generation != entry.Slot.Generation {
			return core.ErrVersionConflict
		}
		a := receipt.Authority
		chain := audit.Chain{Environment: q.Ref.Environment, Wallet: q.Ref.Wallet, Actor: a.Actor}
		key, e := criticalAuthority(ctx, tx, chain, a.DeviceID, a.Version, true)
		if e != nil {
			return e
		}
		codec, _ := canonical.NewExposureCodec()
		sig, _ := crypt.NewExposureSignatures(codec)
		if e = sig.VerifyExposure(ctx, key, signed); e != nil {
			return e
		}
		raw, e := codec.EncodeSignedExposure(signed)
		if e != nil {
			return e
		}
		hash, e := codec.HashSignedExposure(signed)
		if e != nil {
			return e
		}
		jh, e := quotaGateJournal(ctx, tx, q.Ref, a.Actor, audit.ExposureLocked, "gate", receipt.Sequence, [32]byte(hash))
		if e != nil {
			return e
		}
		nextEntry := entry.Clone()
		nextEntry.State = quota.Exposed
		nextEntry.Version++
		nextEntry.UpdatedAt = now
		entryRaw, e := json.Marshal(nextEntry)
		if e != nil || entry.ValidateUpdate(nextEntry) != nil {
			return core.ErrStorageFailure
		}
		next := current
		next.State = job.SigningPending
		next.Attempt = job.SigningAttempt{ID: q.SigningAttemptID, AuthorizationReceiptID: q.ReservationID, ReservationID: q.ReservationID}
		next.Version++
		next.UpdatedAt = now
		if e = current.ValidateUpdate(current.Expected(), next, job.Progress); e != nil {
			return e
		}
		jobRaw, e := json.Marshal(next)
		if e != nil {
			return e
		}
		if e = writeQuotaHead(ctx, tx, expected, now, false); e != nil {
			return e
		}
		result, e := tx.ExecContext(ctx, "UPDATE main.quota_entries SET state=?,version=?,encoded=? WHERE instance_id=? AND request_id=? AND state=? AND version=?", nextEntry.State, int64(nextEntry.Version), entryRaw, q.Ref.Wallet.InstanceID, q.Ref.RequestID, entry.State, int64(entry.Version))
		if e != nil || exactlyOne(result) != nil {
			return core.ErrStorageFailure
		}
		result, e = tx.ExecContext(ctx, "UPDATE main.transaction_jobs_v2 SET state=?,plan_state=?,version=?,updated_at=?,job=? WHERE instance_id=? AND request_id=? AND state=? AND plan_state=? AND version=?", next.State, next.PlanState, int64(next.Version), now.UTC().Format(businessTimeLayout), jobRaw, q.Ref.Wallet.InstanceID, q.Ref.RequestID, current.State, current.PlanState, int64(current.Version))
		if e != nil || exactlyOne(result) != nil {
			return core.ErrStorageFailure
		}
		_, e = tx.ExecContext(ctx, "INSERT INTO main.exposure_receipts(instance_id,request_id,wallet_id,attempt_id,receipt_hash,encoded) VALUES(?,?,?,?,?,?)", q.Ref.Wallet.InstanceID, q.Ref.RequestID, q.Ref.Wallet.WalletID, q.SigningAttemptID, hash[:], raw)
		if e != nil {
			return core.ErrStorageFailure
		}
		_, e = tx.ExecContext(ctx, "INSERT INTO main.signing_gate_records(instance_id,attempt_id,request_id,event_id,exposure_hash,journal_hash,version) VALUES(?,?,?,?,?,?,1)", q.Ref.Wallet.InstanceID, q.SigningAttemptID, q.Ref.RequestID, quota.EventID(q.Ref, "gate"), hash[:], jh[:])
		if e != nil {
			return core.ErrStorageFailure
		}
		out = quota.GateRecord{Exposure: signed, ExposureHash: hash, JournalHash: jh, Version: 1}
		return nil
	})
	if err != nil {
		return quota.GateRecord{}, err
	}
	return
}
