//go:build linux || darwin

package sqlite

import (
	"context"
	"database/sql"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/audit"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

func (r *outboxRepository) ReceivedPage(ctx context.Context, ref core.WalletRef, after int64, limit int) (v []storage.DeliveryRow, err error) {
	if ref.Validate() != nil || after < 0 || limit < 1 || limit > 32 {
		return nil, core.ErrInvalidArgument
	}
	err = r.scope.read(ctx, func(c context.Context, tx *sql.Tx) error {
		host, e := requireInstance(c, tx, ref.InstanceID)
		if e != nil {
			return e
		}
		rows, e := tx.QueryContext(c, `SELECT o.delivery_id,i.encoded,i.audit_key,i.event_hash,i.source_instance,i.source_role,i.event_id,i.destination FROM inbox_delivery_order o JOIN event_inbox i USING(instance_id,wallet_id,source_instance,source_role,event_id,destination) WHERE o.instance_id=? AND o.wallet_id=? AND o.delivery_id>? ORDER BY o.delivery_id LIMIT ?`, ref.InstanceID, ref.WalletID, after, limit)
		if e != nil {
			return e
		}
		defer rows.Close()
		for rows.Next() {
			var row storage.DeliveryRow
			var raw, key, digest []byte
			var event string
			chain := audit.Chain{Environment: host.Environment, Wallet: core.WalletRef{WalletID: ref.WalletID}}
			if e = rows.Scan(&row.ID, &raw, &key, &digest, &chain.Wallet.InstanceID, &chain.Actor, &event, &row.Destination); e != nil {
				return e
			}
			row.Envelope, e = decodeInbox(c, raw, key, digest, chain, event)
			if e != nil {
				return e
			}
			v = append(v, row)
		}
		return rows.Err()
	})
	return
}
