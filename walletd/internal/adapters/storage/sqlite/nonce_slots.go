//go:build linux || darwin

package sqlite

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"errors"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"

	"time"
)

func readNonceCursor(ctx context.Context, tx *sql.Tx, a evm.NonceAccount) (evm.NonceCursor, error) {
	if e := checkTransactionTables(ctx, tx); e != nil {
		return evm.NonceCursor{}, e
	}
	owner, e := nonceOwner(ctx, tx, a, false)
	if e != nil {
		return evm.NonceCursor{}, e
	}
	normalized, _ := a.Address.Hex()
	c := evm.NonceCursor{Account: a}
	var next, largest []byte
	var version, total, count, distinct, slots, active int64
	var env, wallet, address string
	e = tx.QueryRowContext(ctx, "SELECT next_nonce,version,allocation_count,environment,wallet_id,address_id FROM main.nonce_accounts_v2 WHERE instance_id=? AND chain_namespace=? AND chain_id=? AND normalized_address=?", a.InstanceID, a.Chain.Namespace, a.Chain.Reference, normalized).Scan(&next, &version, &total, &env, &wallet, &address)
	missing := errors.Is(e, sql.ErrNoRows)
	if e != nil && !missing {
		return evm.NonceCursor{}, e
	}
	if e = tx.QueryRowContext(ctx, "SELECT count(*),count(DISTINCT nonce),max(nonce) FROM main.nonce_allocations WHERE instance_id=? AND chain_namespace=? AND chain_id=? AND normalized_address=?", a.InstanceID, a.Chain.Namespace, a.Chain.Reference, normalized).Scan(&count, &distinct, &largest); e != nil {
		return evm.NonceCursor{}, e
	}
	if e = tx.QueryRowContext(ctx, "SELECT count(*),coalesce(sum(CASE WHEN state='REUSABLE' THEN 0 ELSE 1 END),0) FROM main.nonce_slots WHERE instance_id=? AND chain_namespace=? AND chain_id=? AND normalized_address=?", a.InstanceID, a.Chain.Namespace, a.Chain.Reference, normalized).Scan(&slots, &active); e != nil {
		return evm.NonceCursor{}, e
	}
	if missing {
		if count != 0 || slots != 0 {
			return evm.NonceCursor{}, core.ErrStorageFailure
		}
		return c, nil
	}
	var inconsistent int
	const checkQuery = `SELECT count(*) FROM main.nonce_slots s
 LEFT JOIN main.nonce_release_checkpoints r ON r.instance_id=s.instance_id AND r.request_id=s.request_id AND r.generation=s.generation
 LEFT JOIN main.transaction_jobs_v2 j ON j.instance_id=s.instance_id AND j.request_id=s.request_id
 LEFT JOIN main.replacement_nonce_releases vr ON vr.instance_id=s.instance_id AND vr.anchor_request_id=s.request_id AND vr.generation=s.generation
 LEFT JOIN main.mpc_nonce_outcomes m ON m.instance_id=s.instance_id AND m.anchor_id=s.request_id AND m.outcome='RELEASED'
 WHERE s.instance_id=? AND s.chain_namespace=? AND s.chain_id=? AND s.normalized_address=? AND (
    (s.state='REUSABLE' AND vr.anchor_request_id IS NULL AND m.anchor_id IS NULL AND
     (r.request_id IS NULL OR j.request_id IS NULL OR j.state NOT IN ('CANCELLED','EXPIRED') OR j.plan_state!='INVALIDATED' OR j.version!=r.job_version))
    OR (s.state='RESERVED' AND (r.request_id IS NOT NULL OR vr.anchor_request_id IS NOT NULL OR m.anchor_id IS NOT NULL))
 )`
	if e = tx.QueryRowContext(ctx, checkQuery, a.InstanceID, a.Chain.Namespace, a.Chain.Reference, normalized).Scan(&inconsistent); e != nil {
		return evm.NonceCursor{}, e
	}
	if inconsistent != 0 {
		return evm.NonceCursor{}, core.ErrStorageFailure
	}
	if len(next) != 8 || len(largest) != 8 || version < 1 || total < 1 || total > version || count != total || slots != distinct || active < 0 || active > slots || env != a.Environment || wallet != string(owner.Ref.Wallet.WalletID) || address != owner.Ref.AddressID {
		return evm.NonceCursor{}, core.ErrStorageFailure
	}
	maxNonce := binary.BigEndian.Uint64(largest)
	c.Next = binary.BigEndian.Uint64(next)
	c.Version = core.StateVersion(version)
	finalized, e := finalizedOutstanding(ctx, tx, a)
	if e != nil {
		return evm.NonceCursor{}, e
	}
	executed, e := remoteOutstanding(ctx, tx, a, normalized)
	if e != nil {
		return c, e
	}
	finalized += executed
	if finalized > uint64(active) {
		return evm.NonceCursor{}, core.ErrStorageFailure
	}
	c.Outstanding = uint64(active) - finalized
	if maxNonce == ^uint64(0) || c.Next != maxNonce+1 || c.Validate() != nil {
		return evm.NonceCursor{}, core.ErrStorageFailure
	}
	return c, nil
}

func readAllocation(ctx context.Context, tx *sql.Tx, ref evm.NonceLeaseRef) (evm.NonceLease, error) {
	v, e := scanNonceLease(tx.QueryRowContext(ctx, "SELECT "+nonceColumns+",generation FROM main.nonce_allocations WHERE instance_id=? AND request_id=?", ref.Wallet.InstanceID, ref.RequestID))
	if e != nil {
		return evm.NonceLease{}, e
	}
	if v.Ref != ref {
		return evm.NonceLease{}, core.ErrScopeMismatch
	}
	return v, nil
}
func readReleaseCheckpoint(ctx context.Context, tx *sql.Tx, s evm.NonceSlot) error {
	var c evm.NonceReleaseCheckpoint
	var generation, version int64
	var proof []byte
	var at string
	e := tx.QueryRowContext(ctx, "SELECT wallet_id,generation,job_version,operation_id,proof_hash,released_at FROM main.nonce_release_checkpoints WHERE instance_id=? AND request_id=?", s.Account.InstanceID, s.Lease.RequestID).Scan(&c.Lease.Wallet.WalletID, &generation, &version, &c.Operation.OperationID, &proof, &at)
	if errors.Is(e, sql.ErrNoRows) {
		return readReplacementNonceRelease(ctx, tx, s)
	}
	if e != nil {
		return core.ErrStorageFailure
	}
	c.Lease.Wallet.InstanceID = s.Account.InstanceID
	c.Lease.RequestID = s.Lease.RequestID
	c.Generation = core.StateVersion(generation)
	c.JobVersion = core.StateVersion(version)
	c.Operation.Scope = core.OperationScope{InstanceID: s.Account.InstanceID, WalletID: c.Lease.Wallet.WalletID}
	if len(proof) != 32 {
		return core.ErrStorageFailure
	}
	copy(c.ProofHash[:], proof)
	c.ReleasedAt, e = storedTime(at)
	if e != nil || c.Validate() != nil || c.Lease != s.Lease || c.Generation != s.Generation {
		return core.ErrStorageFailure
	}
	current, e := readTransactionJob(ctx, tx, job.JobRef{Environment: s.Account.Environment, Wallet: s.Lease.Wallet, RequestID: s.Lease.RequestID})
	if e != nil || current.Version != c.JobVersion || current.PlanState != job.PlanInvalidated || current.State != job.Cancelled && current.State != job.Expired || current.Attempt != (job.SigningAttempt{}) || !current.UpdatedAt.Equal(c.ReleasedAt) {
		return core.ErrStorageFailure
	}
	op, e := readOperation(ctx, tx, c.Operation)
	if e != nil || op.State != core.OperationSucceeded || op.Kind != core.OperationAuthenticatedRequest {
		return core.ErrStorageFailure
	}
	encoded, e := json.Marshal(c)
	if e != nil || !bytes.Equal(encoded, op.Result) {
		return core.ErrStorageFailure
	}
	var proofs int
	e = tx.QueryRowContext(ctx, "SELECT count(*) FROM main.replay_records WHERE instance_id=? AND wallet_id=? AND operation_id=? AND proof_hash=? AND principal_type IN ('agent','owner')", s.Account.InstanceID, s.Lease.Wallet.WalletID, c.Operation.OperationID, c.ProofHash[:]).Scan(&proofs)
	if e != nil || proofs < 1 {
		return core.ErrStorageFailure
	}

	_, e = readAbortEvent(ctx, tx, current.Ref, c)
	return e
}
func readNonceSlot(ctx context.Context, tx *sql.Tx, a evm.NonceAccount, n evm.Nonce) (evm.NonceSlot, error) {
	if a.Validate() != nil || n.Validate() != nil {
		return evm.NonceSlot{}, core.ErrInvalidArgument
	}
	owner, e := nonceOwner(ctx, tx, a, false)
	if e != nil {
		return evm.NonceSlot{}, e
	}
	normalized, _ := a.Address.Hex()
	number, _ := n.Uint64()
	s := evm.NonceSlot{Account: a, Nonce: n}
	var wallet, address string
	var generation, version int64
	e = tx.QueryRowContext(ctx, "SELECT wallet_id,address_id,request_id,generation,version,state FROM main.nonce_slots WHERE instance_id=? AND chain_namespace=? AND chain_id=? AND normalized_address=? AND nonce=?", a.InstanceID, a.Chain.Namespace, a.Chain.Reference, normalized, nonceInteger(number)).Scan(&wallet, &address, &s.Lease.RequestID, &generation, &version, &s.State)
	if e != nil {
		return evm.NonceSlot{}, rowError(e)
	}
	s.Lease.Wallet = owner.Ref.Wallet
	s.Generation = core.StateVersion(generation)
	s.Version = core.StateVersion(version)
	if wallet != string(owner.Ref.Wallet.WalletID) || address != owner.Ref.AddressID || generation < 1 || version < 1 || s.Validate() != nil {
		return evm.NonceSlot{}, core.ErrStorageFailure
	}
	last, e := readAllocation(ctx, tx, s.Lease)
	if e != nil || last.Account != a || last.Nonce != n || last.AddressID != address || last.Generation != s.Generation {
		return evm.NonceSlot{}, core.ErrStorageFailure
	}
	var count, maxGeneration int64
	e = tx.QueryRowContext(ctx, "SELECT count(*),max(generation) FROM main.nonce_allocations WHERE instance_id=? AND chain_namespace=? AND chain_id=? AND normalized_address=? AND nonce=?", a.InstanceID, a.Chain.Namespace, a.Chain.Reference, normalized, nonceInteger(number)).Scan(&count, &maxGeneration)
	if e != nil || count != generation || maxGeneration != generation {
		return evm.NonceSlot{}, core.ErrStorageFailure
	}
	if remote, handled, e := projectRemoteNonce(ctx, tx, s); e != nil || handled {
		return remote, e
	}
	if s.State == evm.NonceReusable {
		if e = readReleaseCheckpoint(ctx, tx, s); e != nil {
			return evm.NonceSlot{}, e
		}
	}
	return projectNonceFinality(ctx, tx, s)
}
func readNonceLease(ctx context.Context, tx *sql.Tx, ref evm.NonceLeaseRef) (evm.NonceLease, error) {
	v, e := readAllocation(ctx, tx, ref)
	if e != nil {
		return evm.NonceLease{}, e
	}
	owner, e := nonceOwner(ctx, tx, v.Account, false)
	if e != nil {
		return evm.NonceLease{}, e
	}
	if v.Ref.Wallet != owner.Ref.Wallet || v.AddressID != owner.Ref.AddressID {
		return evm.NonceLease{}, core.ErrStorageFailure
	}
	slot, e := readNonceSlot(ctx, tx, v.Account, v.Nonce)
	if e != nil {
		return evm.NonceLease{}, e
	}
	if slot.Generation < v.Generation || slot.Generation == v.Generation && slot.Lease != v.Ref {
		return evm.NonceLease{}, core.ErrStorageFailure
	}
	if _, e = readNonceCursor(ctx, tx, v.Account); e != nil {
		return evm.NonceLease{}, e
	}
	return v, nil
}
func selectNonce(ctx context.Context, tx *sql.Tx, a evm.NonceAccount, confirmed, pending uint64) (evm.NonceSelection, error) {
	if e := checkAccountAuthority(ctx, tx, a); e != nil {
		return evm.NonceSelection{}, e
	}
	c, e := readNonceCursor(ctx, tx, a)
	if e != nil {
		return evm.NonceSelection{}, e
	}
	normalized, _ := a.Address.Hex()
	var raw []byte
	// A released slot below confirmed is retained for reorg/evidence reconciliation,
	// but cannot be assigned from this observed canonical state.
	e = tx.QueryRowContext(ctx, "SELECT nonce FROM main.nonce_slots WHERE instance_id=? AND chain_namespace=? AND chain_id=? AND normalized_address=? AND state='REUSABLE' AND nonce>=? AND NOT EXISTS(SELECT 1 FROM main.nonce_finalizations f WHERE f.instance_id=nonce_slots.instance_id AND f.chain_namespace=nonce_slots.chain_namespace AND f.chain_id=nonce_slots.chain_id AND f.normalized_address=nonce_slots.normalized_address AND f.nonce=nonce_slots.nonce) ORDER BY nonce LIMIT 1", a.InstanceID, a.Chain.Namespace, a.Chain.Reference, normalized, nonceInteger(confirmed)).Scan(&raw)
	if errors.Is(e, sql.ErrNoRows) {
		blocker, x := nonceBlocker(ctx, tx, a, confirmed, pending, time.Now().UTC())
		if x != nil {
			return evm.NonceSelection{}, x
		}
		if blocker.AppendBlocked {
			return evm.NonceSelection{}, core.ErrInvalidTransition
		}
		return evm.SelectNonce(c, confirmed, pending, nil)
	}
	if e != nil {
		return evm.NonceSelection{}, e
	}
	if len(raw) != 8 {
		return evm.NonceSelection{}, core.ErrStorageFailure
	}
	n, e := evm.NewNonce(binary.BigEndian.Uint64(raw))
	if e != nil {
		return evm.NonceSelection{}, core.ErrStorageFailure
	}
	slot, e := readNonceSlot(ctx, tx, a, n)
	if e != nil {
		return evm.NonceSelection{}, e
	}
	return evm.SelectNonce(c, confirmed, pending, &slot)
}
func (r *nonceRepository) Slot(ctx context.Context, a evm.NonceAccount, n evm.Nonce) (out evm.NonceSlot, err error) {
	err = r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		var e error
		if _, e = readNonceCursor(ctx, tx, a); e != nil {
			return e
		}
		out, e = readNonceSlot(ctx, tx, a, n)
		return e
	})
	if err != nil {
		return evm.NonceSlot{}, err
	}
	return out, nil
}
func (r *nonceRepository) Select(ctx context.Context, a evm.NonceAccount, c, p uint64) (out evm.NonceSelection, err error) {
	err = r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		var e error
		out, e = selectNonce(ctx, tx, a, c, p)
		return e
	})
	if err != nil {
		return evm.NonceSelection{}, err
	}
	return out, nil
}
func createSlotLease(ctx context.Context, tx *sql.Tx, expected evm.NonceCursor, v evm.NonceLease) error {
	if expected.Validate() != nil || v.Validate() != nil || expected.Account != v.Account {
		return core.ErrInvalidArgument
	}
	owner, e := nonceOwner(ctx, tx, v.Account, true)
	if e != nil {
		return e
	}
	if owner.Ref.Wallet != v.Ref.Wallet || owner.Ref.AddressID != v.AddressID {
		return core.ErrScopeMismatch
	}
	old, e := readNonceLease(ctx, tx, v.Ref)
	if e == nil {
		if old.RequestHash != v.RequestHash || old.Account != v.Account || old.AddressID != v.AddressID || old.PlanVersion != v.PlanVersion {
			return core.ErrIdempotencyConflict
		}
		return core.ErrAlreadyExists
	}
	if !errors.Is(e, core.ErrNotFound) {
		return e
	}
	current, e := readNonceCursor(ctx, tx, v.Account)
	if e != nil {
		return e
	}
	if current != expected {
		return core.ErrVersionConflict
	}
	selected, e := selectNonce(ctx, tx, v.Account, v.ConfirmedNonce, v.PendingNonce)
	if e != nil {
		return e
	}
	if selected.Nonce != v.Nonce || selected.Generation != v.Generation {
		return core.ErrVersionConflict
	}
	number, _ := v.Nonce.Uint64()
	next := max(current.Next, number+1)
	normalized, _ := v.Account.Address.Hex()
	var result sql.Result
	if current.Version == 0 {
		result, e = tx.ExecContext(ctx, "INSERT INTO main.nonce_accounts_v2(instance_id,chain_namespace,chain_id,normalized_address,environment,wallet_id,address_id,next_nonce,version,allocation_count) VALUES(?,?,?,?,?,?,?,?,?,?)", v.Account.InstanceID, v.Account.Chain.Namespace, v.Account.Chain.Reference, normalized, v.Account.Environment, v.Ref.Wallet.WalletID, v.AddressID, nonceInteger(next), 1, 1)
	} else {
		result, e = tx.ExecContext(ctx, "UPDATE main.nonce_accounts_v2 SET next_nonce=?,version=version+1,allocation_count=allocation_count+1 WHERE instance_id=? AND chain_namespace=? AND chain_id=? AND normalized_address=? AND next_nonce=? AND version=?", nonceInteger(next), v.Account.InstanceID, v.Account.Chain.Namespace, v.Account.Chain.Reference, normalized, nonceInteger(current.Next), int64(current.Version))
	}
	if e != nil || exactlyOne(result) != nil {
		return core.ErrStorageFailure
	}
	if selected.Reuse {
		s := selected.Slot
		result, e = tx.ExecContext(ctx, "UPDATE main.nonce_slots SET request_id=?,generation=?,version=version+1,state='RESERVED' WHERE instance_id=? AND chain_namespace=? AND chain_id=? AND normalized_address=? AND nonce=? AND request_id=? AND generation=? AND version=? AND state='REUSABLE'", v.Ref.RequestID, int64(v.Generation), v.Account.InstanceID, v.Account.Chain.Namespace, v.Account.Chain.Reference, normalized, nonceInteger(number), s.Lease.RequestID, int64(s.Generation), int64(s.Version))
	} else {
		result, e = tx.ExecContext(ctx, "INSERT INTO main.nonce_slots(instance_id,chain_namespace,chain_id,normalized_address,nonce,wallet_id,address_id,request_id,generation,version,state) VALUES(?,?,?,?,?,?,?,?,1,1,'RESERVED')", v.Account.InstanceID, v.Account.Chain.Namespace, v.Account.Chain.Reference, normalized, nonceInteger(number), v.Ref.Wallet.WalletID, v.AddressID, v.Ref.RequestID)
	}
	if e != nil || exactlyOne(result) != nil {
		return core.ErrStorageFailure
	}
	result, e = tx.ExecContext(ctx, "INSERT INTO main.nonce_allocations("+nonceColumns+",generation) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", v.Account.InstanceID, v.Ref.RequestID, v.Ref.Wallet.WalletID, v.AddressID, v.Account.Chain.Namespace, v.Account.Chain.Reference, normalized, v.Account.Environment, v.PlanVersion, v.RequestHash[:], nonceInteger(number), v.State, int64(v.Version), nonceInteger(v.ObservedBlock.Number), v.ObservedBlock.Hash[:], nonceInteger(v.ConfirmedNonce), nonceInteger(v.PendingNonce), v.ObservedAt.UTC().Format(businessTimeLayout), v.CreatedAt.UTC().Format(businessTimeLayout), int64(v.Generation))
	if e != nil || exactlyOne(result) != nil {
		return core.ErrStorageFailure
	}
	return nil
}
