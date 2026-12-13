//go:build linux || darwin

package sqlite

import (
	"bytes"
	"context"
	"database/sql"
	cc "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	crypto "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/audit"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/outbox"
	"time"
)

const dueOutbox = "((state='READY' AND next_at<=?) OR (state='CLAIMED' AND lease_until<=?))"

func (r *outboxRepository) DueWallets(ctx context.Context, id core.InstanceID, role core.NodeRole, d outbox.Destination, after string, now time.Time, limit int) (ids []core.WalletID, err error) {
	err = r.scope.use(ctx, func(c context.Context, tx *sql.Tx) error {
		if !id.Valid() || !role.Valid() || d.Validate() != nil || !core.ValidTime(now) || limit < 1 || limit > 100 {
			return core.ErrInvalidArgument
		}
		rows, e := tx.QueryContext(c, "SELECT DISTINCT wallet_id FROM event_outbox WHERE instance_id=? AND actor=? AND destination=? AND destination_kind=? AND wallet_id>? AND "+dueOutbox+" ORDER BY wallet_id LIMIT ?", id, role, d.ID, d.Kind, after, outboxTime(now), outboxTime(now), limit)
		if e != nil {
			return e
		}
		ids, e = collectWalletIDs(rows)
		return e
	})
	return
}
func (r *outboxRepository) Accept(ctx context.Context, ref core.WalletRef, d outbox.Destination, v outbox.Envelope) error {
	return r.scope.use(ctx, func(c context.Context, tx *sql.Tx) error {
		ev := v.Signed.Event
		src := ev.Chain
		if ref.Validate() != nil || d.Validate() != nil || v.Signed.Validate() != nil || ref.WalletID != src.Wallet.WalletID {
			return core.ErrScopeMismatch
		}
		host, e := requireInstance(c, tx, ref.InstanceID)
		if e != nil {
			return e
		}
		if host.Environment != src.Environment || (d.Kind == outbox.CLI && (ref != src.Wallet || host.NodeRole != src.Actor)) || (d.Kind == outbox.Mirror && (ref == src.Wallet || host.NodeRole == src.Actor)) || d.Kind == outbox.Webhook {
			return core.ErrScopeMismatch
		}
		codec, e := cc.NewAuditCodec()
		if e != nil {
			return e
		}
		sig, e := crypto.NewAuditSignatures(codec)
		if e != nil {
			return e
		}
		if e = sig.VerifyAudit(c, v.AuditKey, v.Signed); e != nil {
			return e
		}
		hash, e := codec.HashSignedAudit(v.Signed)
		if e != nil {
			return e
		}
		raw, e := codec.EncodeSignedAudit(v.Signed)
		if e != nil {
			return e
		}
		_, e = tx.ExecContext(c, `INSERT INTO event_inbox VALUES(?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT DO NOTHING`, ref.InstanceID, ref.WalletID, src.Wallet.InstanceID, src.Actor, ev.EventID, ev.Sequence, d.ID, d.Kind, hash[:], v.AuditKey[:], raw)
		if e != nil {
			return e
		}
		var saved []byte
		e = tx.QueryRowContext(c, "SELECT encoded FROM event_inbox WHERE instance_id=? AND wallet_id=? AND source_instance=? AND source_role=? AND event_id=? AND destination=? AND kind=? AND audit_key=?", ref.InstanceID, ref.WalletID, src.Wallet.InstanceID, src.Actor, ev.EventID, d.ID, d.Kind, v.AuditKey[:]).Scan(&saved)
		if e == sql.ErrNoRows || e == nil && !bytes.Equal(saved, raw) {
			return core.ErrIdempotencyConflict
		}
		if e == nil {
			_, e = tx.ExecContext(c, "INSERT INTO inbox_delivery_order(instance_id,wallet_id,source_instance,source_role,event_id,destination) VALUES(?,?,?,?,?,?) ON CONFLICT DO NOTHING", ref.InstanceID, ref.WalletID, src.Wallet.InstanceID, src.Actor, ev.EventID, d.ID)
		}
		return e
	})
}
func (r *outboxRepository) Received(ctx context.Context, ref core.WalletRef, k outbox.Ref) (v outbox.Envelope, err error) {
	err = r.scope.use(ctx, func(c context.Context, tx *sql.Tx) error {
		if ref.Validate() != nil || k.Validate() != nil || ref.WalletID != k.Chain.Wallet.WalletID {
			return core.ErrScopeMismatch
		}
		var raw, key, hash []byte
		e := tx.QueryRowContext(c, "SELECT encoded,audit_key,event_hash FROM event_inbox WHERE instance_id=? AND wallet_id=? AND source_instance=? AND source_role=? AND event_id=? AND destination=? AND kind=?", ref.InstanceID, ref.WalletID, k.Chain.Wallet.InstanceID, k.Chain.Actor, k.EventID, k.Destination.ID, k.Destination.Kind).Scan(&raw, &key, &hash)
		if e != nil {
			return rowError(e)
		}
		v, e = decodeInbox(c, raw, key, hash, k.Chain, k.EventID)
		return e
	})
	return
}

func decodeInbox(c context.Context, raw, key, hash []byte, chain audit.Chain, event string) (v outbox.Envelope, err error) {
	codec, e := cc.NewAuditCodec()
	if e != nil {
		return v, e
	}
	v.Signed, e = codec.DecodeSignedAudit(raw)
	if e != nil || len(key) != 32 || v.Signed.Event.Chain != chain || v.Signed.Event.EventID != event {
		return v, core.ErrStorageFailure
	}
	copy(v.AuditKey[:], key)
	h, e := codec.HashSignedAudit(v.Signed)
	if e != nil || !bytes.Equal(h[:], hash) {
		return v, core.ErrStorageFailure
	}
	sig, e := crypto.NewAuditSignatures(codec)
	if e != nil {
		return v, e
	}
	return v, sig.VerifyAudit(c, v.AuditKey, v.Signed)
}
