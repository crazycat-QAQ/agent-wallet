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
	"time"
)

func quotaEvent(ref job.JobRef, kind string) string { return quota.EventID(ref, kind) }
func readAuthorization(ctx context.Context, tx *sql.Tx, ref job.JobRef, effects bool) (out quota.SignedAuthorization, err error) {
	var wallet string
	var raw, hash []byte
	e := tx.QueryRowContext(ctx, "SELECT wallet_id,receipt_hash,encoded FROM main.authorization_receipts WHERE instance_id=? AND request_id=?", ref.Wallet.InstanceID, ref.RequestID).Scan(&wallet, &hash, &raw)
	if e != nil {
		return out, rowError(e)
	}
	c, x := canonical.NewAuthorizationCodec()
	if x != nil {
		return out, x
	}
	out, e = c.DecodeSignedAuthorization(raw)
	if e != nil || out.Receipt.Reservation.Ref != ref || wallet != string(ref.Wallet.WalletID) || len(hash) != 32 {
		return quota.SignedAuthorization{}, core.ErrStorageFailure
	}
	h, e := c.HashSignedAuthorization(out)
	if e != nil || !bytes.Equal(hash, h[:]) {
		return quota.SignedAuthorization{}, core.ErrStorageFailure
	}
	a := out.Receipt.Authority
	chain := audit.Chain{Environment: ref.Environment, Wallet: ref.Wallet, Actor: a.Actor}
	key, e := criticalAuthority(ctx, tx, chain, a.DeviceID, a.Version, false)
	if e != nil {
		return quota.SignedAuthorization{}, e
	}
	sig, _ := crypt.NewAuthorizationSignatures(c)
	if sig.VerifyAuthorization(ctx, key, out) != nil {
		return quota.SignedAuthorization{}, core.ErrStorageFailure
	}
	current, e := readQuotaEntry(ctx, tx, ref)
	if e != nil || !quota.SameReservation(current, out.Receipt.Reservation) {
		return quota.SignedAuthorization{}, core.ErrStorageFailure
	}
	if effects {
		event, e := readAudit(ctx, tx, chain, quotaEvent(ref, "auth"))
		if e != nil || event.Event.CreatedAt.Before(out.Receipt.CreatedAt) || event.Event.Fact != (audit.Fact{Kind: audit.Authorized, SubjectID: current.ID, Version: out.Receipt.Sequence, StateHash: [32]byte(h)}) {
			return quota.SignedAuthorization{}, core.ErrStorageFailure
		}
		if _, e = readLinkedJournal(ctx, tx, chain, event.Event.EventID, &event); e != nil {
			return quota.SignedAuthorization{}, e
		}
	}
	if effects {
		if handled, e := readFinalityResolution(ctx, tx, current); e != nil {
			return quota.SignedAuthorization{}, e
		} else if handled {
			return out, nil
		}
	}
	if effects && current.State == quota.Released {
		var eventID string
		if e = tx.QueryRowContext(ctx, "SELECT event_id FROM main.quota_releases WHERE instance_id=? AND request_id=?", ref.Wallet.InstanceID, ref.RequestID).Scan(&eventID); e != nil || eventID != quota.EventID(ref, "release") {
			return quota.SignedAuthorization{}, core.ErrStorageFailure
		}
		checkpoint, e := readAbortCheckpoint(ctx, tx, ref)
		if e != nil {
			return quota.SignedAuthorization{}, e
		}
		j, e := readTransactionJob(ctx, tx, ref)
		if e != nil {
			return quota.SignedAuthorization{}, e
		}
		kind := audit.Cancelled
		if j.State == job.Expired {
			kind = audit.Expired
		}
		event, e := readAudit(ctx, tx, chain, eventID)
		if e != nil || event.Event.CreatedAt.Before(current.UpdatedAt) || event.Event.Fact != (audit.Fact{Kind: kind, SubjectID: ref.RequestID, Version: current.Version, StateHash: checkpoint.ProofHash}) {
			return quota.SignedAuthorization{}, core.ErrStorageFailure
		}
	}
	if effects && (current.State == quota.Exposed || current.State == quota.Settled) {
		if _, e = readGateRecord(ctx, tx, ref); e != nil {
			return quota.SignedAuthorization{}, e
		}
		if current.State == quota.Settled {
			if _, e = readQuotaSettlement(ctx, tx, ref); e != nil {
				return quota.SignedAuthorization{}, e
			}
		}
	}
	return out, nil
}
func (r *quotaRepository) Authorization(ctx context.Context, ref job.JobRef) (out quota.SignedAuthorization, err error) {
	err = r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if e := quotaAuthority(ctx, tx, quota.ScopeOf(ref)); e != nil {
			return e
		}
		var e error
		out, e = readAuthorization(ctx, tx, ref, true)
		return e
	})
	if err != nil {
		return quota.SignedAuthorization{}, err
	}
	return
}
func sameQuotaHead(a, b quota.Head) bool {
	return a.Scope == b.Scope && a.Version == b.Version && a.Count == b.Count && a.UpdatedAt.Equal(b.UpdatedAt)
}
func writeQuotaHead(ctx context.Context, tx *sql.Tx, h quota.Head, now time.Time, create bool) error {
	if h.Validate() != nil || uint64(h.Version) >= core.MaxVersion || now.Before(h.UpdatedAt) || !core.ValidTime(now) || create && h.Count >= quota.MaxEntries {
		return core.ErrInvalidTransition
	}
	count := h.Count
	if create {
		count++
	}
	at := now.UTC().Format(businessTimeLayout)
	if h.Version == 0 {
		_, e := tx.ExecContext(ctx, "INSERT INTO main.quota_heads(instance_id,wallet_id,environment,version,entry_count,updated_at) VALUES(?,?,?,?,?,?)", h.Scope.Wallet.InstanceID, h.Scope.Wallet.WalletID, h.Scope.Environment, 1, count, at)
		if e != nil {
			return core.ErrStorageFailure
		}
		return nil
	}
	result, e := tx.ExecContext(ctx, "UPDATE main.quota_heads SET version=version+1,entry_count=?,updated_at=? WHERE instance_id=? AND wallet_id=? AND environment=? AND version=? AND entry_count=?", count, at, h.Scope.Wallet.InstanceID, h.Scope.Wallet.WalletID, h.Scope.Environment, int64(h.Version), h.Count)
	if e != nil || exactlyOne(result) != nil {
		return core.ErrStorageFailure
	}
	return nil
}
func (r *quotaRepository) Reserve(ctx context.Context, expected quota.Head, signed quota.SignedAuthorization) error {
	return r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if err := r.scope.checkSigning(core.RoleLocal); err != nil {
			return err
		}
		if signed.Validate() != nil || expected.Validate() != nil {
			return core.ErrInvalidArgument
		}
		receipt := signed.Receipt
		c := receipt.Reservation
		now := receipt.CreatedAt
		if expected.Scope != quota.ScopeOf(c.Ref) || receipt.Sequence != expected.Version+1 || !now.Before(c.ValidUntil) {
			return core.ErrScopeMismatch
		}
		s, e := readQuotaSnapshot(ctx, tx, expected.Scope)
		if e != nil {
			return e
		}
		if !sameQuotaHead(expected, s.Head) {
			return core.ErrVersionConflict
		}
		for _, v := range s.Entries {
			if e = verifyQuotaEntryBinding(ctx, tx, v); e != nil {
				return e
			}
			if v.Ref == c.Ref {
				return core.ErrAlreadyExists
			}
		}
		current, e := readTransactionJob(ctx, tx, c.Ref)
		if e != nil {
			return e
		}
		if current.State != job.AgentConfirmed || current.Version != receipt.JobVersion || current.Plan != c.Plan || current.ConfirmationProofHash != c.ProofHash || current.Agent != receipt.Agent || current.Attempt != (job.SigningAttempt{}) || now.Before(current.UpdatedAt) {
			return core.ErrInvalidTransition
		}
		confirmed, e := readConfirmation(ctx, tx, c.Ref)
		if e != nil || confirmed.Job.ConfirmationProofHash != c.ProofHash {
			return core.ErrStorageFailure
		}
		prepared, e := readPrepared(ctx, tx, c.Ref)
		if e != nil {
			return e
		}
		if !prepared.ValidUntil.IsZero() && c.ValidUntil.After(prepared.ValidUntil) {
			return core.ErrInvalidTransition
		}
		codec, _ := canonical.New()
		wire, e := codec.EncodeSignedAgentRequest(prepared.Proof)
		if e != nil || authenticatedEnvelopeHash(identity.DomainAgentRequest, wire) != receipt.IntentProofHash {
			return core.ErrStorageFailure
		}
		lease, e := readNonceLease(ctx, tx, evm.NonceLeaseRef{Wallet: c.Ref.Wallet, RequestID: c.Ref.RequestID})
		if e != nil {
			return e
		}
		n, _ := lease.Nonce.Uint64()
		if c.Slot != (quota.Slot{Account: lease.Account, Nonce: n, Generation: lease.Generation}) {
			return core.ErrScopeMismatch
		}
		slot, e := readNonceSlot(ctx, tx, lease.Account, lease.Nonce)
		if e != nil || slot.State != evm.NonceReserved || slot.Lease != lease.Ref || slot.Generation != lease.Generation {
			return core.ErrVersionConflict
		}
		p, e := readCurrentPolicy(ctx, tx, c.Ref.Wallet)
		if e != nil {
			return e
		}
		f := p.Signed.Manifest.Fields()
		if p.Hash != c.PolicyHash || p.Head().Version != c.PolicyVersion || c.ValidUntil.UnixMilli() > int64(f.ExpiresAt) || now.UnixMilli() < int64(f.NotBefore) {
			return core.ErrAuthorizationDenied
		}
		mc, _ := canonical.NewPolicyManifestCodec()
		rh, e := mc.HashRules(f.Rules)
		if e != nil || rh != receipt.RulesHash {
			return core.ErrStorageFailure
		}
		var actual evm.PolicyUsage
		for _, rule := range f.Rules.EVM {
			if rule.Selection == c.Plan.Binding.Selection {
				v, x := evm.EvaluatePolicyRules(rule, prepared.Plan)
				if x != nil || v.Reason != evm.RulesPassed {
					return core.ErrAuthorizationDenied
				}
				actual = v.Usage
			}
		}
		if !quota.SameUsage(c.EVM, actual) {
			return core.ErrSigningInputMismatch
		}
		if _, e = quota.Assess(f.Rules, s, c, now, false); e != nil {
			return e
		}
		i, e := requireInstance(ctx, tx, c.Ref.Wallet.InstanceID)
		if e != nil {
			return e
		}
		w, e := readWallet(ctx, tx, c.Ref.Wallet, i)
		if e != nil || w.State != core.WalletActive || w.Version != receipt.WalletVersion {
			return core.ErrAuthorizationDenied
		}
		agent, e := getAgent(ctx, tx, current.Agent.Credential)
		if e != nil || agent.Status != identity.CredentialActive || agent.Version != receipt.AgentRecordVersion || agent.BindingVersion != current.Agent.BindingVersion || !f.Agent.MatchesCredential(agent) {
			return core.ErrAuthorizationDenied
		}
		a := receipt.Authority
		chain := audit.Chain{Environment: c.Ref.Environment, Wallet: c.Ref.Wallet, Actor: a.Actor}
		key, e := criticalAuthority(ctx, tx, chain, a.DeviceID, a.Version, true)
		if e != nil {
			return e
		}
		ac, _ := canonical.NewAuthorizationCodec()
		sig, _ := crypt.NewAuthorizationSignatures(ac)
		if e = sig.VerifyAuthorization(ctx, key, signed); e != nil {
			return e
		}
		raw, e := ac.EncodeSignedAuthorization(signed)
		if e != nil {
			return e
		}
		hash, e := ac.HashSignedAuthorization(signed)
		if e != nil {
			return e
		}
		entry, e := json.Marshal(c)
		if e != nil {
			return e
		}
		if e = writeQuotaHead(ctx, tx, expected, now, true); e != nil {
			return e
		}
		_, e = tx.ExecContext(ctx, "INSERT INTO main.quota_entries(instance_id,request_id,wallet_id,reservation_id,state,version,encoded) VALUES(?,?,?,?,?,?,?)", c.Ref.Wallet.InstanceID, c.Ref.RequestID, c.Ref.Wallet.WalletID, c.ID, c.State, int64(c.Version), entry)
		if e != nil {
			return core.ErrStorageFailure
		}
		_, e = tx.ExecContext(ctx, "INSERT INTO main.authorization_receipts(instance_id,request_id,wallet_id,event_id,receipt_hash,encoded) VALUES(?,?,?,?,?,?)", c.Ref.Wallet.InstanceID, c.Ref.RequestID, c.Ref.Wallet.WalletID, quota.EventID(c.Ref, "auth"), hash[:], raw)
		if e != nil {
			return core.ErrStorageFailure
		}
		return nil
	})
}

func effectiveAbortDeadline(ctx context.Context, tx *sql.Tx, p evm.PreparedRecord) (time.Time, error) {
	return quotaAbortDeadline(ctx, tx, p.Job.Ref, p.ValidUntil)
}
func quotaAbortDeadline(ctx context.Context, tx *sql.Tx, ref job.JobRef, until time.Time) (time.Time, error) {
	v, e := readQuotaEntry(ctx, tx, ref)
	if e == nil {
		if until.IsZero() || v.ValidUntil.Before(until) {
			until = v.ValidUntil
		}
	} else if !errors.Is(e, core.ErrNotFound) {
		return time.Time{}, e
	}
	return until, nil
}
func releaseQuotaForAbort(ctx context.Context, tx *sql.Tx, ref job.JobRef, now time.Time) error {
	v, e := readQuotaEntry(ctx, tx, ref)
	if errors.Is(e, core.ErrNotFound) {
		return nil
	}
	if e != nil {
		return e
	}
	if v.State != quota.Reserved {
		return core.ErrInvalidTransition
	}
	if _, e = readAuthorization(ctx, tx, ref, true); e != nil {
		return e
	}
	s, e := readQuotaSnapshot(ctx, tx, quota.ScopeOf(ref))
	if e != nil {
		return e
	}
	if now.Before(v.CreatedAt) || now.Before(s.Head.UpdatedAt) {
		return core.ErrInvalidTransition
	}
	next := v.Clone()
	next.State = quota.Released
	next.Version++
	next.UpdatedAt = now
	raw, e := json.Marshal(next)
	if e != nil || v.ValidateUpdate(next) != nil {
		return core.ErrStorageFailure
	}
	if e = writeQuotaHead(ctx, tx, s.Head, now, false); e != nil {
		return e
	}
	result, e := tx.ExecContext(ctx, "UPDATE main.quota_entries SET state=?,version=?,encoded=? WHERE instance_id=? AND request_id=? AND version=? AND state=?", next.State, int64(next.Version), raw, ref.Wallet.InstanceID, ref.RequestID, int64(v.Version), v.State)
	if e != nil || exactlyOne(result) != nil {
		return core.ErrStorageFailure
	}
	_, e = tx.ExecContext(ctx, "INSERT INTO main.quota_releases(instance_id,request_id,event_id) VALUES(?,?,?)", ref.Wallet.InstanceID, ref.RequestID, quota.EventID(ref, "release"))
	if e != nil {
		return core.ErrStorageFailure
	}
	return nil
}
