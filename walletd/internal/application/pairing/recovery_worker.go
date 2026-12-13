package pairing

import (
	"context"
	"errors"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

const waitingCancellation = "WAITING_OWNER_CANCELLATION"
const waitingBudget = "WAITING_OWNER_BUDGET"

// ReconcileRecovery only classifies the remaining recovery work from B's
// verified ledger. policy-finality already polls every reserved/exposed row,
// including the old versions and Owner cancellations, using the original ref.
func (n *TaskParticipant) ReconcileRecovery(ctx context.Context, ref core.WalletRef) error {
	s := n.s
	if s.d.Role != core.RolePolicy || ref.InstanceID != s.d.Instance {
		return core.ErrScopeMismatch
	}
	return s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		if e := tx.AuthorityStateRecoveryGuard().CheckSigning(c, core.RolePolicy); e != nil {
			return e
		}
		w, e := tx.Wallets().Get(c, ref)
		if e != nil {
			return e
		}
		if w.State != core.WalletRecoveryLocked {
			return nil
		}
		rec, e := tx.DeviceRecovery().Get(c, ref)
		if e != nil {
			return e
		}
		subject := string(rec.Freeze.ID)
		state := "WAITING_OWNER_REPLACEMENT"
		replacement, e := tx.DeviceRecovery().Replacement(c, ref)
		if e != nil && !errors.Is(e, core.ErrNotFound) {
			return e
		}
		if e == nil && replacement.Confirmed {
			snap, e := verifiedQuota(c, tx, quota.Scope{Environment: s.d.Environment, Wallet: ref})
			if e != nil {
				return e
			}
			// Different versions of the same physical nonce share a recovery decision.
			covered := map[quota.Slot]bool{}
			approved := map[quota.Slot]bool{}
			risks := map[quota.Slot]bool{}
			state = "WAITING_OWNER_COMPLETE"
			for _, v := range snap.Entries {
				if v.State != quota.Exposed && v.State != quota.Reserved {
					continue
				}
				slot := v.Slot
				slot.Generation = 1
				risks[slot] = true
				if v.Source == quota.SourceRecoveryCancel && v.State == quota.Reserved && s.d.Now().Before(v.ValidUntil) {
					approved[slot] = true
				}
				if v.Source == quota.SourceRecoveryCancel && v.State == quota.Exposed {
					covered[slot] = true
				}
			}
			if len(risks) > 0 {
				state = "WAITING_CHAIN_FINALITY"
			}
			for k := range risks {
				if approved[k] {
					state = "WAITING_APPROVED_DELIVERY"
					continue
				}
				if !covered[k] {
					state = waitingCancellation
					break
				}
			}
			if state == waitingCancellation {
				prior, e := tx.Recovery().Check(c, ref, "recovery", subject)
				if e == nil && (prior.State == waitingBudget || prior.State == "WAITING_OWNER_CONFIRMATION") {
					state = prior.State
				} else if e != nil && !errors.Is(e, core.ErrNotFound) {
					return e
				}
			}
		}
		return tx.Recovery().SaveCheck(c, ref, storage.MaintenanceCheck{Kind: "recovery", Subject: subject, State: state, CheckedAt: s.d.Now().UTC()})
	})
}
