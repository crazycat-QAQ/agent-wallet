//go:build linux || darwin

package sqlite

import (
	"context"
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"errors"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
)

// Resolve the physical slot from immutable local records. All variants share
// the anchor's slot. An unsigned variant alone cannot make that slot reusable.
func mirrorNonceOutcome(c context.Context, tx *sql.Tx, ref job.JobRef, decision quota.MPCResolution) error {
	anchor := evm.NonceLeaseRef{Wallet: ref.Wallet, RequestID: ref.RequestID}
	original, e := readTransactionJob(c, tx, ref)
	if errors.Is(e, core.ErrNotFound) {
		v, e := readReplacement(c, tx, ref)
		if e != nil {
			return e
		}
		if v.PlanHash != decision.PlanHash {
			return core.ErrScopeMismatch
		}
		if decision.Final == nil {
			return nil
		}
		anchor = v.Anchor
	} else if e != nil {
		return e
	} else if original.Plan.Hash != decision.PlanHash {
		return core.ErrScopeMismatch
	}
	alloc, e := readAllocation(c, tx, anchor)
	if e != nil {
		return e
	}
	var prior string
	e = tx.QueryRowContext(c, "SELECT request_id FROM mpc_nonce_outcomes WHERE instance_id=? AND anchor_id=?", anchor.Wallet.InstanceID, anchor.RequestID).Scan(&prior)
	if e == nil {
		other, e := remoteDecision(c, tx, anchor.Wallet, prior)
		if e != nil {
			return e
		}
		if other.Final == nil && decision.Final == nil && prior == ref.RequestID || other.Final != nil && decision.Final != nil && other.Final.TransactionHash == decision.Final.TransactionHash {
			return nil
		}
		return core.ErrIdempotencyConflict
	}
	if !errors.Is(e, sql.ErrNoRows) {
		return e
	}
	addr, e := alloc.Account.Address.Hex()
	if e != nil {
		return e
	}
	n, _ := alloc.Nonce.Uint64()
	outcome, state := "SETTLED", evm.NonceReserved
	if decision.Final == nil {
		outcome, state = "RELEASED", evm.NonceReusable
	}
	result, e := tx.ExecContext(c, "UPDATE nonce_slots SET state=?,version=version+1 WHERE instance_id=? AND request_id=? AND generation=? AND state='RESERVED' AND nonce=?", state, anchor.Wallet.InstanceID, anchor.RequestID, alloc.Generation, nonceInteger(n))
	if e != nil {
		return e
	}
	if e = exactlyOne(result); e != nil {
		return e
	}
	result, e = tx.ExecContext(c, "UPDATE nonce_accounts_v2 SET version=version+1 WHERE instance_id=? AND chain_namespace=? AND chain_id=? AND normalized_address=?", anchor.Wallet.InstanceID, alloc.Account.Chain.Namespace, alloc.Account.Chain.Reference, addr)
	if e != nil {
		return e
	}
	if e = exactlyOne(result); e != nil {
		return e
	}
	_, e = tx.ExecContext(c, "INSERT INTO mpc_nonce_outcomes(instance_id,anchor_id,request_id,outcome) VALUES(?,?,?,?)", anchor.Wallet.InstanceID, anchor.RequestID, ref.RequestID, outcome)
	return e
}

func remoteDecision(c context.Context, tx *sql.Tx, w core.WalletRef, request string) (out quota.MPCResolution, err error) {
	row, e := readPeerRecord(c, tx, w.InstanceID, peering.QuotaDecision, request)
	if e != nil {
		return out, e
	}
	var signed struct{ Resolution quota.MPCResolution }
	if json.Unmarshal(row.Body.Payload, &signed) != nil {
		return out, core.ErrStorageFailure
	}
	v := signed.Resolution
	hash, e := v.Hash()
	if e != nil || v.Ref.RequestID != request || v.Ref.Wallet.WalletID != w.WalletID || hash != row.Body.SourceHash || ((row.Body.State == "RELEASED") != (v.Final == nil)) {
		return out, core.ErrStorageFailure
	}
	return v, nil
}

func projectRemoteNonce(c context.Context, tx *sql.Tx, s evm.NonceSlot) (evm.NonceSlot, bool, error) {
	var id, state string
	e := tx.QueryRowContext(c, "SELECT request_id,outcome FROM mpc_nonce_outcomes WHERE instance_id=? AND anchor_id=?", s.Account.InstanceID, s.Lease.RequestID).Scan(&id, &state)
	if errors.Is(e, sql.ErrNoRows) {
		return s, false, nil
	}
	if e != nil {
		return s, false, e
	}
	v, e := remoteDecision(c, tx, s.Lease.Wallet, id)
	if e != nil {
		return s, false, e
	}
	if id == s.Lease.RequestID {
		jobRef := job.JobRef{Environment: s.Account.Environment, Wallet: s.Lease.Wallet, RequestID: id}
		j, e := readTransactionJob(c, tx, jobRef)
		if e != nil || j.Plan.Hash != v.PlanHash {
			return s, false, core.ErrStorageFailure
		}
	}
	if v.Final == nil {
		if state != "RELEASED" || id != s.Lease.RequestID || s.State != evm.NonceReusable {
			return s, false, core.ErrStorageFailure
		}
	} else {
		if state != "SETTLED" || s.State != evm.NonceReserved {
			return s, false, core.ErrStorageFailure
		}
		if id != s.Lease.RequestID {
			r, e := readReplacement(c, tx, job.JobRef{Environment: s.Account.Environment, Wallet: s.Lease.Wallet, RequestID: id})
			if e != nil || r.Anchor != s.Lease || r.Slot.Generation != s.Generation || r.PlanHash != v.PlanHash {
				return s, false, core.ErrStorageFailure
			}
		}
		s.State = evm.NonceFinalized
	}
	return s, true, nil
}

func remoteOutstanding(c context.Context, tx *sql.Tx, a evm.NonceAccount, normalized string) (uint64, error) {
	rows, e := tx.QueryContext(c, `SELECT s.nonce FROM mpc_nonce_outcomes m JOIN nonce_slots s ON s.instance_id=m.instance_id AND s.request_id=m.anchor_id
 WHERE s.instance_id=? AND s.chain_namespace=? AND s.chain_id=? AND s.normalized_address=?`, a.InstanceID, a.Chain.Namespace, a.Chain.Reference, normalized)
	if e != nil {
		return 0, e
	}
	var numbers []uint64
	for rows.Next() {
		var n []byte
		if e = rows.Scan(&n); e != nil || len(n) != 8 {
			rows.Close()
			return 0, core.ErrStorageFailure
		}
		numbers = append(numbers, binary.BigEndian.Uint64(n))
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return 0, e
	}
	var finalized uint64
	for _, number := range numbers {
		n, e := evm.NewNonce(number)
		if e != nil {
			return 0, e
		}
		slot, e := readNonceSlot(c, tx, a, n)
		if e != nil {
			return 0, e
		}
		switch slot.State {
		case evm.NonceFinalized:
			finalized++
		case evm.NonceReusable:
		default:
			return 0, core.ErrStorageFailure
		}
	}
	return finalized, nil
}
