//go:build linux || darwin

package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/audit"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/replacement"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
)

type mpcReservation struct {
	Entry   quota.Entry
	Variant *struct {
		Parent string
		Kind   replacement.Kind
	} `json:"variant"`
}

func readMPCReservation(ctx context.Context, tx *sql.Tx, e quota.Entry) (mpcReservation, peering.SignedRecord, error) {
	r, err := readPeerRecord(ctx, tx, e.Ref.Wallet.InstanceID, peering.SpendAuthorization, e.Ref.RequestID)
	if err != nil {
		return mpcReservation{}, r, err
	}
	var body mpcReservation
	if r.Body.State != "RESERVED" || json.Unmarshal(r.Body.Payload, &body) != nil || !quota.SameReservation(body.Entry, e) {
		return mpcReservation{}, r, core.ErrStorageFailure
	}
	return body, r, nil
}

func verifyMPCQuota(ctx context.Context, tx *sql.Tx, e quota.Entry) error {
	_, r, err := readMPCReservation(ctx, tx, e)
	if err != nil {
		return err
	}
	switch e.State {
	case quota.Released, quota.Settled:
		if err := verifyMPCResolution(ctx, tx, e); err != nil {
			return err
		}
	case quota.Exposed:
		if _, err := readGateRecord(ctx, tx, e.Ref); err != nil {
			return err
		}
	case quota.Reserved:
	default:
		return core.ErrStorageFailure
	}
	fact, err := readAudit(ctx, tx, audit.Chain{Environment: e.Ref.Environment, Wallet: e.Ref.Wallet, Actor: core.RolePolicy}, quota.EventID(e.Ref, "auth"))
	if err != nil {
		return err
	}
	if fact.Event.Fact.Kind != audit.Authorized || fact.Event.Fact.SubjectID != e.ID || fact.Event.Fact.StateHash != [32]byte(r.Proof.Message.Header.BodyHash) {
		return core.ErrStorageFailure
	}
	b := e.Plan.Binding
	addr, err := e.Slot.Account.Address.Hex()
	if err != nil {
		return err
	}
	var wid, key, path string
	if err := tx.QueryRowContext(ctx, "SELECT wallet_id,key_ref,path FROM main.mpc_spend_addresses WHERE instance_id=? AND chain_id=? AND address=?", b.Wallet.InstanceID, b.Selection.Chain.Reference, addr).Scan(&wid, &key, &path); err != nil {
		return err
	}
	if wid != string(b.Wallet.WalletID) || key != b.KeyRef || path != b.DerivationPath {
		return core.ErrScopeMismatch
	}
	return nil
}

// The caller has verified both Agent proofs, B's Config and the derived address
// and appended the signed receipt and audit in this very transaction.
func (r *quotaRepository) ReserveMPC(c context.Context, head quota.Head, e quota.Entry) error {
	return r.scope.use(c, func(ctx context.Context, tx *sql.Tx) error {
		if err := r.scope.checkSigning(core.RolePolicy); err != nil {
			return err
		}
		if e.Validate() != nil || e.State != quota.Reserved || e.Plan.Binding.BackendID != wallet.MPCBackendID || head.Scope != quota.ScopeOf(e.Ref) {
			return core.ErrInvalidArgument
		}
		i, err := requireInstance(ctx, tx, e.Ref.Wallet.InstanceID)
		if err != nil {
			return err
		}
		if i.NodeRole != core.RolePolicy {
			return core.ErrScopeMismatch
		}
		snap, err := readQuotaSnapshot(ctx, tx, head.Scope)
		if err != nil {
			return err
		}
		if !sameQuotaHead(head, snap.Head) {
			return core.ErrVersionConflict
		}
		b := e.Plan.Binding
		addr, err := e.Slot.Account.Address.Hex()
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, "INSERT INTO main.mpc_spend_addresses(instance_id,chain_id,address,wallet_id,key_ref,path) VALUES(?,?,?,?,?,?) ON CONFLICT(instance_id,chain_id,address) DO NOTHING", b.Wallet.InstanceID, b.Selection.Chain.Reference, addr, b.Wallet.WalletID, b.KeyRef, b.DerivationPath)
		if err != nil {
			return core.ErrScopeMismatch
		}
		if err = verifyMPCQuota(ctx, tx, e); err != nil {
			return err
		}
		if err = writeQuotaHead(ctx, tx, head, e.CreatedAt, true); err != nil {
			return err
		}
		raw, err := json.Marshal(e)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, "INSERT INTO main.mpc_quota_entries(instance_id,request_id,wallet_id,reservation_id,state,version,encoded) VALUES(?,?,?,?,?,?,?)", b.Wallet.InstanceID, e.Ref.RequestID, b.Wallet.WalletID, e.ID, string(e.State), e.Version, raw)
		return err
	})
}

// Recover fee-only links from the original signed receipts rather than
// rewriting historical quota entries or matching unrelated jobs by nonce.
func loadSpeedupParents(c context.Context, tx *sql.Tx, s *quota.Snapshot) error {
	for _, e := range s.Entries {
		if e.Plan.Binding.BackendID != wallet.MPCBackendID {
			continue
		}
		auth, _, err := readMPCReservation(c, tx, e)
		if err != nil {
			return err
		}
		if auth.Variant != nil && auth.Variant.Kind == replacement.Speedup {
			s.LinkSpeedup(e.Ref.RequestID, auth.Variant.Parent)
		}
	}
	return nil
}
