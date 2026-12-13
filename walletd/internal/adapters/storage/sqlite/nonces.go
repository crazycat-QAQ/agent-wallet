//go:build linux || darwin

package sqlite

import (
	"context"
	"database/sql"
	"encoding/binary"
	address "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/address"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	ports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

type nonceRepository struct{ scope *transactionScope }

var _ ports.NonceRepository = (*nonceRepository)(nil)

const nonceColumns = "instance_id,request_id,wallet_id,address_id,chain_namespace,chain_id,normalized_address,environment,plan_version,request_hash,nonce,state,version,observed_block_number,observed_block_hash,confirmed_nonce,pending_nonce,observed_at,created_at"

func nonceInteger(v uint64) []byte { return binary.BigEndian.AppendUint64(nil, v) }

// Reuse the global address ownership row and actual root. No wallet-specific
// account alias or caller-provided address registration is trusted.
func nonceOwner(ctx context.Context, tx *sql.Tx, a evm.NonceAccount, write bool) (address.Record, error) {
	if a.Validate() != nil {
		return address.Record{}, core.ErrInvalidArgument
	}
	instance, e := requireInstance(ctx, tx, a.InstanceID)
	if e != nil {
		return address.Record{}, e
	}
	if instance.Environment != a.Environment || instance.NodeRole != core.RoleLocal {
		return address.Record{}, core.ErrScopeMismatch
	}
	normalized, _ := a.Address.Hex()
	owner, e := scanAddress(ctx, tx, tx.QueryRowContext(ctx, "SELECT "+addressColumns+" FROM main.wallet_addresses WHERE instance_id=? AND chain_namespace=? AND chain_id=? AND normalized_address=?", a.InstanceID, a.Chain.Namespace, a.Chain.Reference, normalized))
	if e != nil {
		return address.Record{}, e
	}
	if e = checkAddressRoot(ctx, tx, owner.Scope, false); e != nil {
		return address.Record{}, e
	}
	if write {
		w, e := readWallet(ctx, tx, owner.Ref.Wallet, instance)
		if e != nil {
			return address.Record{}, e
		}
		if w.State != core.WalletActive {
			return address.Record{}, core.ErrInvalidTransition
		}
	}
	return owner, nil
}
func scanNonceLease(row rowScanner) (v evm.NonceLease, err error) {
	var normalized, observedAt, createdAt string
	var version, planVersion, generation int64
	var requestHash, nonce, blockNumber, blockHash, confirmed, pending []byte
	err = row.Scan(&v.Account.InstanceID, &v.Ref.RequestID, &v.Ref.Wallet.WalletID, &v.AddressID, &v.Account.Chain.Namespace, &v.Account.Chain.Reference, &normalized, &v.Account.Environment, &planVersion, &requestHash, &nonce, &v.State, &version, &blockNumber, &blockHash, &confirmed, &pending, &observedAt, &createdAt, &generation)
	if err != nil {
		return evm.NonceLease{}, rowError(err)
	}
	if len(requestHash) != 32 || len(nonce) != 8 || len(blockNumber) != 8 || len(blockHash) != 32 || len(confirmed) != 8 || len(pending) != 8 || version != 1 || planVersion != 1 || generation < 1 {
		return evm.NonceLease{}, core.ErrStorageFailure
	}
	v.Generation = core.StateVersion(generation)
	v.Ref.Wallet.InstanceID = v.Account.InstanceID
	v.PlanVersion = uint32(planVersion)
	v.Version = core.StateVersion(version)
	v.Account.Address, err = evm.ParseCanonicalAddress(normalized)
	if err != nil {
		return evm.NonceLease{}, core.ErrStorageFailure
	}
	v.Nonce, err = evm.NewNonce(binary.BigEndian.Uint64(nonce))
	if err != nil {
		return evm.NonceLease{}, core.ErrStorageFailure
	}
	copy(v.RequestHash[:], requestHash)
	copy(v.ObservedBlock.Hash[:], blockHash)
	v.ObservedBlock.Number = binary.BigEndian.Uint64(blockNumber)
	v.ConfirmedNonce = binary.BigEndian.Uint64(confirmed)
	v.PendingNonce = binary.BigEndian.Uint64(pending)
	v.ObservedAt, err = storedTime(observedAt)
	if err != nil {
		return evm.NonceLease{}, core.ErrStorageFailure
	}
	v.CreatedAt, err = storedTime(createdAt)
	if err != nil || v.Validate() != nil {
		return evm.NonceLease{}, core.ErrStorageFailure
	}
	return v, nil
}
func (r *nonceRepository) Get(ctx context.Context, ref evm.NonceLeaseRef) (out evm.NonceLease, err error) {
	err = r.scope.read(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if ref.Validate() != nil {
			return core.ErrInvalidArgument
		}
		if _, e := requireInstance(ctx, tx, ref.Wallet.InstanceID); e != nil {
			return e
		}
		var e error
		out, e = readNonceLease(ctx, tx, ref)
		return e
	})
	if err != nil {
		return evm.NonceLease{}, err
	}
	return out, nil
}
func (r *nonceRepository) Cursor(ctx context.Context, a evm.NonceAccount) (out evm.NonceCursor, err error) {
	err = r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if e := checkAccountAuthority(ctx, tx, a); e != nil {
			return e
		}
		var e error
		out, e = readNonceCursor(ctx, tx, a)
		return e
	})
	if err != nil {
		return evm.NonceCursor{}, err
	}
	return out, nil
}
func (r *nonceRepository) Create(ctx context.Context, expected evm.NonceCursor, v evm.NonceLease) error {
	return r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		return createSlotLease(ctx, tx, expected, v)
	})
}
