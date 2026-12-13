//go:build linux || darwin

package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/signing"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	"time"
)

// Only a verified durable signature can publish a signed MPC job on A.
// Both domain transitions and the caller's audit events commit in one UOW.
func (r *transactionRepository) CompleteMPC(ctx context.Context, ref job.JobRef, cp signing.SignatureCommitment, attempt string, now time.Time) (out job.Job, err error) {
	err = r.scope.use(ctx, func(c context.Context, tx *sql.Tx) error {
		old, e := readTransactionJob(c, tx, ref)
		if e != nil {
			return e
		}
		kept, e := readCommitment(c, tx, ref.Wallet, ref.RequestID)
		if e != nil {
			return e
		}
		if cp != kept || old.Binding.BackendID != wallet.MPCBackendID || cp.PlanHash != [32]byte(old.Plan.Hash) {
			return core.ErrScopeMismatch
		}
		res := job.SigningResult{ID: cp.LogicalKey, Hash: cp.SignatureHash}
		if old.State == job.Signed {
			if old.Result != res || old.Attempt.ID != attempt {
				return core.ErrIdempotencyConflict
			}
			out = old
			return nil
		}
		mid := old
		mid.State = job.SigningPending
		mid.Version++
		mid.UpdatedAt = now
		mid.Attempt = job.SigningAttempt{ID: attempt, ReservationID: ref.RequestID, AuthorizationReceiptID: ref.RequestID}
		if e = old.ValidateUpdate(old.Expected(), mid, job.Progress); e != nil {
			return e
		}
		out = mid
		out.Version++
		out.State = job.Signed
		out.Result = res
		if e = mid.ValidateUpdate(mid.Expected(), out, job.Progress); e != nil {
			return e
		}
		raw, e := json.Marshal(out)
		if e != nil {
			return e
		}
		affected, e := tx.ExecContext(c, "UPDATE main.transaction_jobs_v2 SET state=?,version=?,updated_at=?,job=? WHERE instance_id=? AND wallet_id=? AND request_id=? AND state=? AND version=?", out.State, int64(out.Version), now.UTC().Format(businessTimeLayout), raw, ref.Wallet.InstanceID, ref.Wallet.WalletID, ref.RequestID, old.State, int64(old.Version))
		if e != nil {
			return e
		}
		return exactlyOne(affected)
	})
	return
}
