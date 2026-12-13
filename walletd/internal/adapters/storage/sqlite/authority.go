//go:build linux || darwin

package sqlite

import (
	"context"
	"database/sql"
	"encoding/hex"

	"errors"
	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/audit"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/journal"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/recovery"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

func blockedError(role core.NodeRole) error {
	switch role {
	case core.RolePolicy:
		return core.ErrPolicyStateRecoveryBlocked
	case core.RoleLocal:
		return core.ErrLocalStateRecoveryBlocked
	default:
		return core.ErrScopeMismatch
	}
}
func (s *Store) AuthorityStatus(role core.NodeRole) string {
	if !role.Valid() || !s.authorityBlocked.Load() {
		return ""
	}
	return blockedError(role).Error()
}
func (t *transactionPorts) AuthorityStateRecoveryGuard() storage.AuthorityStateRecoveryGuard {
	return t.scope
}
func (s *transactionScope) checkSigning(role core.NodeRole) error {
	if !role.Valid() {
		return core.ErrInvalidArgument
	}
	if s.authorityBlocked != nil && s.authorityBlocked() {
		return blockedError(role)
	}
	return nil
}
func (s *transactionScope) CheckSigning(ctx context.Context, role core.NodeRole) error {
	return s.read(ctx, func(context.Context, *sql.Tx) error { return s.checkSigning(role) })
}

// Called before exposing listeners or launching recovery workers. Never treat
// a cancelled or busy read as evidence of ledger loss.
func (s *Store) persistAuthorityBlock(ctx context.Context) error {
	s.authorityBlocked.Store(true)
	_, e := s.directory.AuthorityBlocked(ctx, true)
	return e
}

// VerifyAuthorityState checks retained journal links and accounting in a
// consistent snapshot before startup. A known-old prefix cannot become fresh
// simply because both its head and its signatures are internally consistent.
func (s *Store) VerifyAuthorityState(ctx context.Context, id core.InstanceID, role core.NodeRole, env string, anchors []recovery.TrustedJournalHead) error {
	if !role.Valid() || !id.Valid() || !core.ValidToken(env, core.MaxEnvironmentBytes) {
		return core.ErrInvalidArgument
	}
	if s.authorityBlocked.Load() {
		return s.persistAuthorityBlock(ctx)
	}
	trusted := make(map[core.WalletID]recovery.TrustedJournalHead, len(anchors))
	for _, h := range anchors {
		if _, dup := trusted[h.Wallet]; dup || !h.Valid() {
			return core.ErrInvalidArgument
		}
		trusted[h.Wallet] = h
	}
	err := s.WithinTransaction(ctx, func(p storage.TxPorts) error {
		return p.(*transactionPorts).scope.use(p.Context(), func(c context.Context, tx *sql.Tx) error {
			instance, e := requireInstance(c, tx, id)
			if e != nil {
				return e
			}
			if instance.Environment != env || instance.NodeRole != role {
				return core.ErrScopeMismatch
			}
			rows, e := tx.QueryContext(c, "SELECT wallet_id FROM wallet_metadata WHERE instance_id=? AND mode=? ORDER BY wallet_id", id, authorityWalletMode(role))
			if e != nil {
				return e
			}
			ids, e := collectWalletIDs(rows)
			if e != nil {
				return e
			}
			for _, w := range ids {
				scope := audit.Chain{Environment: env, Wallet: core.WalletRef{InstanceID: id, WalletID: w}, Actor: role}
				if e = verifyAuthorityWallet(c, tx, scope, trusted[w]); e != nil {
					return e
				}
				delete(trusted, w)
			}
			if len(trusted) > 0 {
				return core.ErrNotFound
			}
			return nil
		})
	})
	if err == nil {
		return nil
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	// A timeout or transient connection error aborts this start without declaring
	// a disaster. Proven missing/corrupt evidence latches across future boots.
	if !authorityEvidenceInvalid(err) {
		return err
	}
	return s.persistAuthorityBlock(ctx)
}
func authorityWalletMode(role core.NodeRole) core.WalletMode {
	if role == core.RolePolicy {
		return core.WalletMPC2of2
	}
	return core.WalletLocalHD
}
func collectWalletIDs(rows *sql.Rows) ([]core.WalletID, error) {
	defer rows.Close()
	var ids []core.WalletID
	for rows.Next() {
		var id core.WalletID
		if e := rows.Scan(&id); e != nil {
			return nil, e
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}
func verifyAuthorityWallet(c context.Context, tx *sql.Tx, chain audit.Chain, anchor recovery.TrustedJournalHead) error {
	snap, e := readQuotaSnapshot(c, tx, quota.Scope{Environment: chain.Environment, Wallet: chain.Wallet})
	if e != nil {
		return e
	}
	entries := make(map[string]quota.Entry, len(snap.Entries))
	for _, v := range snap.Entries {
		if e = verifyQuotaEntryBinding(c, tx, v); e != nil {
			return e
		}
		entries[v.Ref.RequestID] = v
	}
	if e = verifyAuthorityAudit(c, tx, chain, entries); e != nil {
		return e
	}
	head, e := readJournalHead(c, tx, chain)
	if e != nil {
		return e
	}
	if head.Sequence < anchor.Sequence {
		return core.ErrStorageFailure
	}
	rows, e := tx.QueryContext(c, "SELECT event_id FROM signed_critical_records WHERE instance_id=? AND wallet_id=? AND actor=? ORDER BY sequence", chain.Wallet.InstanceID, chain.Wallet.WalletID, chain.Actor)
	if e != nil {
		return e
	}
	defer rows.Close()
	codec, e := canonical.NewCriticalCodec()
	if e != nil {
		return e
	}
	var prev journal.Hash
	var seq core.StateVersion
	for rows.Next() {
		var id string
		if e = rows.Scan(&id); e != nil {
			return e
		}
		record, e := readJournal(c, tx, chain, id)
		if e != nil {
			return e
		}
		seq++
		if record.Record.PreviousHash != prev || record.Record.Sequence != seq {
			return core.ErrStorageFailure
		}
		prev, e = codec.HashSignedCritical(record)
		if e != nil {
			return e
		}
		if seq == anchor.Sequence && hex.EncodeToString(prev[:]) != anchor.Hash {
			return core.ErrStorageFailure
		}

	}
	if e = rows.Err(); e != nil {
		return e
	}
	if prev != head.Hash || seq != head.Sequence {
		return core.ErrStorageFailure
	}
	return nil
}

// Walk the audit chain independently of the Journal index. In particular,
// deleting both an entire journal suffix and its head must not hide a Gate
// whose signed audit (or an authorization whose reservation vanished) survives.
func verifyAuthorityAudit(c context.Context, tx *sql.Tx, chain audit.Chain, entries map[string]quota.Entry) error {
	head, e := readAuditHead(c, tx, chain)
	if e != nil {
		return e
	}
	rows, e := tx.QueryContext(c, `SELECT event_id FROM signed_audit_events
 WHERE instance_id=? AND wallet_id=? AND actor=? ORDER BY sequence`, chain.Wallet.InstanceID, chain.Wallet.WalletID, chain.Actor)
	if e != nil {
		return e
	}
	defer rows.Close()
	codec, e := canonical.NewAuditCodec()
	if e != nil {
		return e
	}
	var prev audit.Hash
	var seq core.StateVersion
	for rows.Next() {
		var id string
		if e = rows.Scan(&id); e != nil {
			return e
		}
		signed, e := readAudit(c, tx, chain, id)
		if e != nil {
			return e
		}
		event := signed.Event
		seq++
		if event.Sequence != seq || event.PreviousHash != prev {
			return core.ErrStorageFailure
		}
		prev, e = codec.HashSignedAudit(signed)
		if e != nil {
			return e
		}
		switch event.Fact.Kind {
		case audit.Authorized:
			if _, ok := entries[event.Fact.SubjectID]; !ok {
				return core.ErrStorageFailure
			}
		case audit.ExposureLocked:
			v, ok := entries[event.Fact.SubjectID]
			if !ok || v.State != quota.Exposed && v.State != quota.Settled {
				return core.ErrStorageFailure
			}
			// A signed Gate is always journaled, regardless of the authorization mode.
			if _, e = readJournal(c, tx, chain, id); e != nil {
				return e
			}
		}
	}
	if e = rows.Err(); e != nil {
		return e
	}
	if head.Hash != prev || head.Sequence != seq {
		return core.ErrStorageFailure
	}
	return nil
}

func authorityEvidenceInvalid(err error) bool {
	return errors.Is(err, core.ErrNotFound) || errors.Is(err, core.ErrStorageFailure) || errors.Is(err, core.ErrScopeMismatch) || errors.Is(err, core.ErrInvalidMessageEncoding) || errors.Is(err, core.ErrIdentitySignatureInvalid) || errors.Is(err, core.ErrIdentityKeyMismatch)
}
func (s *transactionScope) VerifyWallet(ctx context.Context, ref core.WalletRef, role core.NodeRole, anchor recovery.TrustedJournalHead) error {
	if !role.Valid() || ref.Validate() != nil {
		return core.ErrInvalidArgument
	}
	return s.use(ctx, func(c context.Context, tx *sql.Tx) error {
		i, e := requireInstance(c, tx, ref.InstanceID)
		if e != nil {
			return e
		}
		if i.NodeRole != role {
			return core.ErrScopeMismatch
		}
		if anchor != (recovery.TrustedJournalHead{}) && (!anchor.Valid() || anchor.Wallet != ref.WalletID) {
			return core.ErrInvalidArgument
		}
		if s.authorityBlocked() {
			return blockedError(role)
		}
		e = verifyAuthorityWallet(c, tx, audit.Chain{Environment: i.Environment, Wallet: ref, Actor: role}, anchor)
		if e != nil && c.Err() == nil && authorityEvidenceInvalid(e) {
			// Latch before releasing the snapshot/writer so signing cannot slip through.
			if x := s.persistAuthorityBlock(c); x != nil {
				return x
			}
			return blockedError(role)
		}
		return e
	})
}
