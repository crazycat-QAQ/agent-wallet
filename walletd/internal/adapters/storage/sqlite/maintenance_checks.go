//go:build linux || darwin

package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"time"
)

func (r *recoveryStore) SaveCheck(ctx context.Context, ref core.WalletRef, v storage.MaintenanceCheck) error {
	if ref.Validate() != nil || !core.ValidTime(v.CheckedAt) || !core.ValidToken(v.Subject, 128) || !core.ValidToken(v.State, 64) || (v.Kind != "backup" && v.Kind != "recovery") {
		return core.ErrInvalidArgument
	}
	raw, e := json.Marshal(v.Locations)
	if e != nil {
		return e
	}
	return r.scope.use(ctx, func(c context.Context, t *sql.Tx) error {
		_, e := t.ExecContext(c, `INSERT INTO maintenance_checks VALUES(?,?,?,?,?,?,?,?)
 ON CONFLICT(instance_id,wallet_id,kind,subject) DO UPDATE SET checked_at=excluded.checked_at,state=excluded.state,verified_at=excluded.verified_at,locations=excluded.locations
 WHERE excluded.checked_at>=maintenance_checks.checked_at`, ref.InstanceID, ref.WalletID, v.Kind, v.Subject, v.CheckedAt.UnixMicro(), v.State, v.VerifiedAt, string(raw))
		return e
	})
}
func (r *recoveryStore) Check(ctx context.Context, ref core.WalletRef, kind, subject string) (v storage.MaintenanceCheck, err error) {
	err = r.scope.use(ctx, func(c context.Context, t *sql.Tx) error {
		var at int64
		var raw string
		e := t.QueryRowContext(c, "SELECT checked_at,state,verified_at,locations FROM maintenance_checks WHERE instance_id=? AND wallet_id=? AND kind=? AND subject=?", ref.InstanceID, ref.WalletID, kind, subject).Scan(&at, &v.State, &v.VerifiedAt, &raw)
		if e != nil {
			return rowError(e)
		}
		v.Kind, v.Subject, v.CheckedAt = kind, subject, time.UnixMicro(at).UTC()
		if json.Unmarshal([]byte(raw), &v.Locations) != nil {
			return core.ErrStorageFailure
		}
		return nil
	})
	return
}
