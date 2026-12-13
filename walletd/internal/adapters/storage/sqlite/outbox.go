//go:build linux || darwin

package sqlite

import (
	"context"
	"database/sql"
	"errors"
	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	audit "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/audit"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/outbox"
	"time"
)

type outboxRepository struct{ scope *transactionScope }

const outboxColumns = "wallet_id,actor,destination_kind,event_hash,state,version,generation,worker_id,lease_until,next_at,reason,created_at,updated_at"

func outboxTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(businessTimeLayout)
}
func readOutbox(ctx context.Context, tx *sql.Tx, ref model.Ref) (out model.Item, err error) {
	if ref.Validate() != nil {
		return out, core.ErrInvalidArgument
	}
	if _, e := auditAuthority(ctx, tx, ref.Chain); e != nil {
		return out, e
	}
	var wallet, actor, kind, lease, next, created, updated string
	var hash []byte
	var version, generation int64
	out.Ref = ref
	e := tx.QueryRowContext(ctx, "SELECT "+outboxColumns+" FROM main.event_outbox WHERE instance_id=? AND event_id=? AND destination=?", ref.Chain.Wallet.InstanceID, ref.EventID, ref.Destination.ID).Scan(&wallet, &actor, &kind, &hash, &out.State, &version, &generation, &out.WorkerID, &lease, &next, &out.Reason, &created, &updated)
	if e != nil {
		return out, rowError(e)
	}
	if wallet != string(ref.Chain.Wallet.WalletID) || actor != string(ref.Chain.Actor) || kind != string(ref.Destination.Kind) {
		return out, core.ErrScopeMismatch
	}
	if len(hash) != 32 || version < 1 || generation < 0 {
		return out, core.ErrStorageFailure
	}
	copy(out.EventHash[:], hash)
	out.Version = core.StateVersion(version)
	out.Generation = core.StateVersion(generation)
	out.NextAt, e = storedTime(next)
	if e != nil {
		return out, e
	}
	out.CreatedAt, e = storedTime(created)
	if e != nil {
		return out, e
	}
	out.UpdatedAt, e = storedTime(updated)
	if e != nil {
		return out, e
	}
	if lease != "" {
		out.LeaseUntil, e = storedTime(lease)
		if e != nil {
			return out, e
		}
	}
	if out.Validate() != nil {
		return out, core.ErrStorageFailure
	}
	event, e := readAudit(ctx, tx, ref.Chain, ref.EventID)
	if e != nil {
		return out, e
	}
	codec, _ := canonical.NewAuditCodec()
	h, e := codec.HashSignedAudit(event)
	if e != nil || h != out.EventHash || out.CreatedAt.Before(event.Event.CreatedAt) {
		return out, core.ErrStorageFailure
	}
	return out, nil
}
func (r *outboxRepository) Get(ctx context.Context, ref model.Ref) (out model.Item, err error) {
	err = r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error { var e error; out, e = readOutbox(ctx, tx, ref); return e })
	if err != nil {
		return model.Item{}, err
	}
	return
}
func (r *outboxRepository) Enqueue(ctx context.Context, c audit.Chain, id string, destinations []model.Destination, now time.Time) error {
	return r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if !core.ValidTime(now) || len(destinations) == 0 || len(destinations) > 32 {
			return core.ErrInvalidArgument
		}
		seen := map[string]bool{}
		event, e := readAudit(ctx, tx, c, id)
		if e != nil {
			return e
		}
		if now.Before(event.Event.CreatedAt) {
			return core.ErrInvalidArgument
		}
		codec, _ := canonical.NewAuditCodec()
		h, e := codec.HashSignedAudit(event)
		if e != nil {
			return e
		}
		for _, d := range destinations {
			if d.Kind == model.CLI && (d.ID == "policy-events" || d.ID == "local-events") {
				var mode core.WalletMode
				if e = tx.QueryRowContext(ctx, "SELECT mode FROM wallet_metadata WHERE instance_id=? AND wallet_id=?", c.Wallet.InstanceID, c.Wallet.WalletID).Scan(&mode); e != nil {
					return e
				}
				if mode == core.WalletMPC2of2 {
					destinations = append(append([]model.Destination(nil), destinations...), model.Destination{ID: model.PeerAudit, Kind: model.Mirror})
				}
				break
			}
		}
		var pending []model.Destination
		for _, d := range destinations {
			if d.Validate() != nil || seen[d.ID] {
				return core.ErrInvalidArgument
			}
			seen[d.ID] = true
			old, e := readOutbox(ctx, tx, model.Ref{Chain: c, EventID: id, Destination: d})
			if e == nil {
				if old.EventHash != h {
					return core.ErrIdempotencyConflict
				}
				continue
			}
			if !errors.Is(e, core.ErrNotFound) {
				return e
			}
			pending = append(pending, d)
		}
		for _, d := range pending {
			_, e := tx.ExecContext(ctx, "INSERT INTO main.event_outbox(instance_id,event_id,wallet_id,actor,destination,destination_kind,event_hash,state,version,generation,worker_id,lease_until,next_at,reason,created_at,updated_at) VALUES(?,?,?,?,?,?,?,'READY',1,0,'','',?,'',?,?)", c.Wallet.InstanceID, id, c.Wallet.WalletID, c.Actor, d.ID, d.Kind, h[:], outboxTime(now), outboxTime(now), outboxTime(now))
			if e != nil {
				return core.ErrStorageFailure
			}
		}
		return nil
	})
}
func (r *outboxRepository) ClaimBatch(ctx context.Context, c audit.Chain, worker string, now, until time.Time, limit int) (out []model.Item, err error) {
	return r.claim(ctx, c, model.Destination{}, worker, now, until, limit)
}
func (r *outboxRepository) ClaimDestination(ctx context.Context, c audit.Chain, d model.Destination, worker string, now, until time.Time, limit int) ([]model.Item, error) {
	if d.Validate() != nil {
		return nil, core.ErrInvalidArgument
	}
	return r.claim(ctx, c, d, worker, now, until, limit)
}
func (r *outboxRepository) claim(ctx context.Context, c audit.Chain, d model.Destination, worker string, now, until time.Time, limit int) (out []model.Item, err error) {
	err = r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if !core.ValidToken(worker, core.MaxIdentifierBytes) || !core.ValidTime(now) || !core.ValidTime(until) || !until.After(now) || until.Sub(now) > 5*time.Minute || limit < 1 || limit > 100 {
			return core.ErrInvalidArgument
		}
		if _, e := auditAuthority(ctx, tx, c); e != nil {
			return e
		}
		query := "SELECT event_id,destination,destination_kind FROM main.event_outbox WHERE instance_id=? AND wallet_id=? AND actor=? AND " + dueOutbox
		args := []any{c.Wallet.InstanceID, c.Wallet.WalletID, c.Actor, outboxTime(now), outboxTime(now)}
		if d.ID != "" {
			query += " AND destination=? AND destination_kind=?"
			args = append(args, d.ID, d.Kind)
		}
		rows, e := tx.QueryContext(ctx, query+" ORDER BY next_at,event_id,destination LIMIT ?", append(args, limit)...)

		if e != nil {
			return e
		}
		var refs []model.Ref
		for rows.Next() {
			ref := model.Ref{Chain: c}
			if e = rows.Scan(&ref.EventID, &ref.Destination.ID, &ref.Destination.Kind); e != nil {
				rows.Close()
				return e
			}
			refs = append(refs, ref)
		}
		e = rows.Err()
		rows.Close()
		if e != nil {
			return e
		}
		var items []model.Item
		for _, ref := range refs {
			item, e := readOutbox(ctx, tx, ref)
			if e != nil {
				return e
			}
			if uint64(item.Version) >= core.MaxVersion || uint64(item.Generation) >= core.MaxVersion || now.Before(item.UpdatedAt) {
				return core.ErrInvalidTransition
			}
			items = append(items, item)
		}
		for _, item := range items {
			result, e := tx.ExecContext(ctx, "UPDATE main.event_outbox SET state='CLAIMED',version=version+1,generation=generation+1,worker_id=?,lease_until=?,reason='',updated_at=? WHERE instance_id=? AND event_id=? AND destination=? AND version=?", worker, outboxTime(until), outboxTime(now), c.Wallet.InstanceID, item.Ref.EventID, item.Ref.Destination.ID, int64(item.Version))
			if e != nil || exactlyOne(result) != nil {
				return core.ErrStorageFailure
			}
			item.State = model.Claimed
			item.Version++
			item.Generation++
			item.WorkerID = worker
			item.LeaseUntil = until
			item.Reason = ""
			item.UpdatedAt = now
			out = append(out, item)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return
}
func (r *outboxRepository) MarkDelivered(ctx context.Context, c model.Claim, now time.Time) error {
	return r.finish(ctx, c, now, time.Time{}, "")
}
func (r *outboxRepository) MarkRetry(ctx context.Context, c model.Claim, now, next time.Time, reason model.RetryReason) error {
	if !reason.Valid() || !core.ValidTime(next) || next.Before(now) {
		return core.ErrInvalidArgument
	}
	return r.finish(ctx, c, now, next, reason)
}
func (r *outboxRepository) finish(ctx context.Context, c model.Claim, now, next time.Time, reason model.RetryReason) error {
	return r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if c.Validate() != nil || !core.ValidTime(now) {
			return core.ErrInvalidArgument
		}
		item, e := readOutbox(ctx, tx, c.Ref)
		if e != nil {
			return e
		}
		if item.WorkerID != c.WorkerID || item.Generation != c.Generation || !item.LeaseUntil.Equal(c.LeaseUntil) {
			return core.ErrVersionConflict
		}
		state := model.Delivered
		if reason != "" {
			state = model.Ready
		}
		if item.State == state && item.Version == c.Version+1 && item.Reason == reason && (reason == "" || item.NextAt.Equal(next)) {
			return nil
		}
		if item.State != model.Claimed || item.Version != c.Version || !now.Before(item.LeaseUntil) || now.Before(item.UpdatedAt) {
			return core.ErrVersionConflict
		}
		if reason == "" {
			next = item.NextAt
		}
		result, e := tx.ExecContext(ctx, "UPDATE main.event_outbox SET state=?,version=version+1,next_at=?,reason=?,updated_at=? WHERE instance_id=? AND event_id=? AND destination=? AND state='CLAIMED' AND version=? AND generation=? AND worker_id=?", state, outboxTime(next), reason, outboxTime(now), c.Ref.Chain.Wallet.InstanceID, c.Ref.EventID, c.Ref.Destination.ID, int64(c.Version), int64(c.Generation), c.WorkerID)
		if e != nil || exactlyOne(result) != nil {
			return core.ErrStorageFailure
		}
		return nil
	})
}
