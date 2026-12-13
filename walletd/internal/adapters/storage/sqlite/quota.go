//go:build linux || darwin

package sqlite

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	quota "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	"io"
)

type quotaRepository struct{ scope *transactionScope }

func quotaAuthority(ctx context.Context, tx *sql.Tx, s quota.Scope) error {
	if s.Validate() != nil {
		return core.ErrInvalidArgument
	}
	i, e := requireInstance(ctx, tx, s.Wallet.InstanceID)
	if e != nil {
		return e
	}
	w, e := readWallet(ctx, tx, s.Wallet, i)
	if e != nil {
		return e
	}
	if i.Environment != s.Environment || i.State != core.InstanceInitialized || !(i.NodeRole == core.RoleLocal && w.Mode == core.WalletLocalHD || i.NodeRole == core.RolePolicy && w.Mode == core.WalletMPC2of2) {
		return core.ErrScopeMismatch
	}
	return nil
}

const quotaEntryView = "(SELECT instance_id,request_id,wallet_id,reservation_id,state,version,encoded,0 AS variant FROM main.quota_entries" +
	" UNION ALL SELECT instance_id,request_id,wallet_id,reservation_id,state,version,encoded,1 AS variant FROM main.quota_variant_entries" +
	" UNION ALL SELECT instance_id,request_id,wallet_id,reservation_id,state,version,encoded,2 AS variant FROM main.mpc_quota_entries)"

const quotaEntryColumns = "request_id,wallet_id,reservation_id,state,version,encoded,variant"

func readQuotaEntry(ctx context.Context, tx *sql.Tx, ref job.JobRef) (out quota.Entry, err error) {
	if ref.Validate() != nil {
		return out, core.ErrInvalidArgument
	}
	row := tx.QueryRowContext(ctx, "SELECT "+quotaEntryColumns+" FROM "+quotaEntryView+" WHERE instance_id=? AND request_id=?", ref.Wallet.InstanceID, ref.RequestID)
	out, err = scanQuotaEntry(row, quota.ScopeOf(ref))
	if err == nil && out.Ref != ref {
		return quota.Entry{}, core.ErrStorageFailure
	}
	return out, err
}

func scanQuotaEntry(row rowScanner, scope quota.Scope) (out quota.Entry, err error) {
	ref := job.JobRef{Environment: scope.Environment, Wallet: scope.Wallet}
	var raw []byte
	var wallet, id, state string
	var ver int64
	var variant int
	if e := row.Scan(&ref.RequestID, &wallet, &id, &state, &ver, &raw, &variant); e != nil {
		return out, rowError(e)
	}
	if len(raw) == 0 || len(raw) > 16384 {
		return out, core.ErrStorageFailure
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&out) != nil || d.Decode(new(any)) != io.EOF || out.Validate() != nil || (variant == 0 && out.Source != "" || variant == 1 && (out.Source == "" || out.Source == quota.SourceRecoveryCancel) || variant == 2 && out.Source != "" && out.Source != quota.SourceRecoveryCancel) {
		return quota.Entry{}, core.ErrStorageFailure
	}
	b, e := json.Marshal(out)
	if e != nil || !bytes.Equal(b, raw) || out.Ref != ref || wallet != string(ref.Wallet.WalletID) || out.ID != id || string(out.State) != state || int64(out.Version) != ver {
		return quota.Entry{}, core.ErrStorageFailure
	}
	return out, nil
}
func readQuotaSnapshot(ctx context.Context, tx *sql.Tx, s quota.Scope) (out quota.Snapshot, err error) {
	if e := quotaAuthority(ctx, tx, s); e != nil {
		return out, e
	}
	out.Head.Scope = s
	var env, at string
	var ver, count int64
	e := tx.QueryRowContext(ctx, "SELECT environment,version,entry_count,updated_at FROM main.quota_heads WHERE instance_id=? AND wallet_id=?", s.Wallet.InstanceID, s.Wallet.WalletID).Scan(&env, &ver, &count, &at)
	if e == nil {
		if env != s.Environment || ver < 1 || count < 1 || count > quota.MaxEntries {
			return out, core.ErrStorageFailure
		}
		out.Head.Version = core.StateVersion(ver)
		out.Head.Count = uint64(count)
		out.Head.UpdatedAt, e = storedTime(at)
		if e != nil {
			return out, e
		}
	} else if !errors.Is(e, sql.ErrNoRows) {
		return out, e
	}
	// Scope the IDs by wallet, then read every matching row by instance and
	// request ID. Filtering the outer rows by wallet would hide an ambiguous
	// request ID in a different wallet's base, replacement or MPC ledger.
	rows, e := tx.QueryContext(ctx, "SELECT "+quotaEntryColumns+" FROM "+quotaEntryView+`
		WHERE instance_id=?1 AND request_id IN (
			SELECT request_id FROM `+quotaEntryView+` WHERE instance_id=?1 AND wallet_id=?2 LIMIT ?3
		) ORDER BY request_id LIMIT ?3`, s.Wallet.InstanceID, s.Wallet.WalletID, quota.MaxEntries+1)
	if e != nil {
		return out, e
	}
	defer rows.Close()
	for rows.Next() {
		if uint64(len(out.Entries)) >= out.Head.Count {
			return quota.Snapshot{}, core.ErrStorageFailure
		}
		v, e := scanQuotaEntry(rows, s)
		if e != nil {
			return quota.Snapshot{}, e
		}
		out.Entries = append(out.Entries, v)
	}
	if e := rows.Err(); e != nil {
		return quota.Snapshot{}, e
	}
	if out.Validate() != nil {
		return quota.Snapshot{}, core.ErrStorageFailure
	}
	return out, nil
}
func (r *quotaRepository) Snapshot(ctx context.Context, s quota.Scope) (out quota.Snapshot, err error) {
	err = r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		var e error
		out, e = readQuotaSnapshot(ctx, tx, s)
		if e != nil {
			return e
		}
		return loadSpeedupParents(ctx, tx, &out)
	})
	if err != nil {
		return quota.Snapshot{}, err
	}
	return
}
func (r *quotaRepository) Get(ctx context.Context, ref job.JobRef) (out quota.Entry, err error) {
	err = r.scope.read(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if e := quotaAuthority(ctx, tx, quota.ScopeOf(ref)); e != nil {
			return e
		}
		var e error
		out, e = readQuotaEntry(ctx, tx, ref)
		return e
	})
	if err != nil {
		return quota.Entry{}, err
	}
	return
}
