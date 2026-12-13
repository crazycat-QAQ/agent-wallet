//go:build linux || darwin

package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	storemodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/storage"
	"time"
)

// Workflow-specific lock admission. Generic wallet state transitions remain
// closed: only a verified, locally signed MPC binding record can enter it.
func (r *peeringRepository) LockWallet(ctx context.Context, ref core.WalletRef, expected core.StateVersion, at time.Time) (out storemodel.WalletMetadata, err error) {
	err = r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if ref.Validate() != nil || expected == 0 || !core.ValidTime(at) {
			return core.ErrInvalidArgument
		}
		parent, e := requireInstance(ctx, tx, ref.InstanceID)
		if e != nil {
			return e
		}
		w, e := readWallet(ctx, tx, ref, parent)
		if e != nil {
			return e
		}
		if w.Mode != core.WalletMPC2of2 || w.Version != expected {
			return core.ErrInvalidTransition
		}
		binding, e := readPeerRecord(ctx, tx, ref.InstanceID, model.WalletBinding, string(ref.WalletID))
		if e != nil {
			return e
		}
		var st struct{ Binding pairing.WalletPeerBinding }
		if json.Unmarshal(binding.Body.Payload, &st) != nil || st.Binding.WalletID != ref.WalletID || st.Binding.Validate() != nil {
			return core.ErrStorageFailure
		}
		// A combined task commits its first binding and empty, locked wallet together.
		taskCreation := false
		if binding.Body.State == "ACTIVE" && w.State == core.WalletCreatePending && w.Version == 1 {
			task, x := readTask(ctx, tx, ref.InstanceID, core.OperationID(binding.Proof.Message.Request.RequestID))
			taskCreation = x == nil && task.Task.Wallet == st.Binding && task.Task.Kind != pairing.KeygenOnly && task.Proof.Message.Header.BodyHash == binding.Body.SourceHash
		}
		if !taskCreation && binding.Body.State != "PENDING" && binding.Body.State != "COMMITTING" && binding.Body.State != "PROPOSED" && binding.Body.State != "REVOKED" && binding.Body.State != "CONFLICT" {
			return core.ErrInvalidTransition
		}
		if w.State == core.WalletRecoveryLocked {
			out = w
			return nil
		}
		if w.State != core.WalletCreatePending && w.State != core.WalletActive && w.State != core.WalletLocked {
			return core.ErrInvalidTransition
		}
		if at.Before(w.UpdatedAt) || uint64(w.Version) >= core.MaxVersion {
			return core.ErrInvalidTransition
		}
		result, e := tx.ExecContext(ctx, "UPDATE main.wallet_metadata SET state='RECOVERY_LOCKED',state_version=state_version+1,updated_at=? WHERE instance_id=? AND wallet_id=? AND state_version=?", at.UTC().Format(businessTimeLayout), ref.InstanceID, ref.WalletID, uint64(expected))
		if e != nil {
			return e
		}
		if e = exactlyOne(result); e != nil {
			return e
		}
		w.State = core.WalletRecoveryLocked
		w.Version++
		w.UpdatedAt = at
		out = w
		return nil
	})
	if err != nil {
		out = storemodel.WalletMetadata{}
	}
	return
}
