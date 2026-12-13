//go:build linux || darwin

package sqlite

import (
	"context"
	"database/sql"
	"encoding/binary"
	"errors"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/reconciliation"
	"time"
)

func accountQuarantine(ctx context.Context, tx *sql.Tx, a evm.NonceAccount) (string, error) {
	address, _ := a.Address.Hex()
	var reason string
	e := tx.QueryRowContext(ctx, "SELECT reason FROM main.nonce_account_quarantines WHERE instance_id=? AND chain_namespace=? AND chain_id=? AND normalized_address=?", a.InstanceID, a.Chain.Namespace, a.Chain.Reference, address).Scan(&reason)
	if errors.Is(e, sql.ErrNoRows) {
		return "", nil
	}
	if e != nil {
		return "", e
	}
	if reason != "EXTERNAL_EXECUTION_UNACCOUNTED" && reason != "FINALITY_CONTRADICTION" {
		return "", core.ErrStorageFailure
	}
	return reason, nil
}

func (r *reconciliationRepository) QuarantineReason(ctx context.Context, a evm.NonceAccount) (out string, err error) {
	err = r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if _, e := nonceOwner(ctx, tx, a, false); e != nil {
			return e
		}
		var e error
		out, e = accountQuarantine(ctx, tx, a)
		return e
	})
	if err != nil {
		return "", err
	}
	return out, nil
}
func checkAccountAuthority(ctx context.Context, tx *sql.Tx, a evm.NonceAccount) error {
	reason, e := accountQuarantine(ctx, tx, a)
	if e != nil {
		return e
	}
	if reason != "" {
		return core.ErrInvalidTransition
	}
	return nil
}
func nonceBlocker(ctx context.Context, tx *sql.Tx, a evm.NonceAccount, confirmed, pending uint64, now time.Time) (out model.Blocker, err error) {
	if a.Validate() != nil || pending < confirmed || !core.ValidTime(now) {
		return out, core.ErrInvalidArgument
	}
	reason, e := accountQuarantine(ctx, tx, a)
	if e != nil {
		return out, e
	}
	if reason != "" {
		return model.Blocker{Phase: "RECOVERY_REQUIRED", Reason: reason, Action: "owner-review-required", AppendBlocked: true}, nil
	}
	address, _ := a.Address.Hex()
	var regressed int
	if e := tx.QueryRowContext(ctx, "SELECT count(*) FROM main.nonce_finalizations WHERE instance_id=? AND chain_namespace=? AND chain_id=? AND normalized_address=? AND nonce>=?", a.InstanceID, a.Chain.Namespace, a.Chain.Reference, address, nonceInteger(confirmed)).Scan(&regressed); e != nil {
		return out, e
	}
	if regressed == 0 {
		if e = tx.QueryRowContext(ctx, "SELECT count(*) FROM nonce_slots s JOIN mpc_nonce_outcomes m ON m.instance_id=s.instance_id AND m.anchor_id=s.request_id WHERE m.outcome='SETTLED' AND s.instance_id=? AND s.chain_namespace=? AND s.chain_id=? AND s.normalized_address=? AND s.nonce>=?", a.InstanceID, a.Chain.Namespace, a.Chain.Reference, address, nonceInteger(confirmed)).Scan(&regressed); e != nil {
			return out, e
		}
	}
	if regressed > 0 {
		return model.Blocker{Phase: "RECOVERY_REQUIRED", Reason: "FINALIZED_NONCE_REGRESSION", Action: "reconcile-and-owner-review", AppendBlocked: true}, nil
	}
	var raw []byte
	e = tx.QueryRowContext(ctx, "SELECT s.nonce FROM main.nonce_slots s WHERE s.instance_id=? AND s.chain_namespace=? AND s.chain_id=? AND s.normalized_address=? AND s.nonce>=? AND NOT EXISTS(SELECT 1 FROM main.nonce_finalizations f WHERE f.instance_id=s.instance_id AND f.chain_namespace=s.chain_namespace AND f.chain_id=s.chain_id AND f.normalized_address=s.normalized_address AND f.nonce=s.nonce) ORDER BY s.nonce LIMIT 1", a.InstanceID, a.Chain.Namespace, a.Chain.Reference, address, nonceInteger(confirmed)).Scan(&raw)
	if errors.Is(e, sql.ErrNoRows) {
		return model.Blocker{Phase: "READY", Action: "prepare-new-business"}, nil
	}
	if e != nil || len(raw) != 8 {
		return out, core.ErrStorageFailure
	}
	nonceValue := binary.BigEndian.Uint64(raw)
	n, _ := evm.NewNonce(nonceValue)
	slot, e := readNonceSlot(ctx, tx, a, n)
	if e != nil {
		return out, e
	}
	out.Slot = slot
	observation, e := readObservation(ctx, tx, a, n)
	if e == nil && observation.Slot.Generation == slot.Generation {
		out.Latest = &observation
	} else if e != nil && !errors.Is(e, core.ErrNotFound) {
		return out, e
	}
	if nonceValue > confirmed && pending <= confirmed {
		out.Phase = "UNTRACKED_NONCE_GAP"
		out.Reason = "MISSING_LOCAL_SOURCE"
		out.Action = "reconcile-and-owner-review"
		out.AppendBlocked = true
		return out, nil
	}
	if slot.State == evm.NonceReusable {
		out.Phase = "SAFE_HOLE"
		out.Reason = "RELIABLY_ABORTED"
		out.Action = "new-business-or-explicit-repair-grant"
		out.AppendBlocked = true
		if nonceValue < pending {
			out.Phase = "RPC_NONCE_CONFLICT"
			out.Reason = "PENDING_CONFLICT"
			out.Action = "reconcile-before-reuse"
		}
		return out, nil
	}
	allocation, e := readAllocation(ctx, tx, slot.Lease)
	if e != nil {
		return out, e
	}
	out.Phase = "PRE_SIGN_HELD"
	out.Reason = "ACTIVE_REQUEST"
	out.Action = "wait-or-explicit-cancel-expire"
	var exposed int
	e = tx.QueryRowContext(ctx, "SELECT (SELECT count(*) FROM main.exposure_receipts WHERE instance_id=? AND request_id=?)+(SELECT count(*) FROM main.replacement_certificates c JOIN main.replacement_records r ON r.instance_id=c.instance_id AND r.request_id=c.request_id WHERE r.instance_id=? AND r.anchor_request_id=? AND r.generation=? AND c.stage='EXPOSURE')", a.InstanceID, slot.Lease.RequestID, a.InstanceID, slot.Lease.RequestID, int64(slot.Generation)).Scan(&exposed)
	if e != nil {
		return out, e
	}
	if exposed > 0 {
		out.Phase = "POSSIBLY_SIGNED"
		out.Reason = "EXECUTABLE_EXPOSURE"
		out.Action = "rebroadcast-same-bytes-or-authorize-same-nonce-repair"
	}
	if out.Latest != nil && out.Latest.State == evm.EvidenceConfirming {
		out.Phase = "OBSERVED_CONSUMED"
		out.Reason = "NOT_FINALIZED"
		out.Action = "wait-for-trusted-finality"
	}
	if pending <= nonceValue && now.Sub(allocation.CreatedAt) >= 5*time.Minute {
		out.AppendBlocked = true
	}
	return out, nil
}
func (r *reconciliationRepository) Blocker(ctx context.Context, a evm.NonceAccount, confirmed, pending uint64, now time.Time) (out model.Blocker, err error) {
	err = r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if _, e := nonceOwner(ctx, tx, a, false); e != nil {
			return e
		}
		var e error
		out, e = nonceBlocker(ctx, tx, a, confirmed, pending, now)
		return e
	})
	if err != nil {
		return model.Blocker{}, err
	}
	return
}
