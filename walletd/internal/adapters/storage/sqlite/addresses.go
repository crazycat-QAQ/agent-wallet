//go:build linux || darwin

package sqlite

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	address "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/address"
	chain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/storage"
	wallet "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	ports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"strings"
)

type addressRepository struct{ scope *transactionScope }

var _ ports.AddressRepository = (*addressRepository)(nil)

const addressColumns = "instance_id,wallet_id,address_id,operation_id,chain_namespace,chain_id,profile_id,rules_version,key_ref,root_identity_hash,backend_id,derivation_scheme,prefix,scope_hash,child_index,path,public_key,normalized_address,state,version,created_at"

func validateAddressScope(s address.Scope) error {
	if s.BackendID == wallet.MPCBackendID && s.Prefix != evm.MPCAllocationPrefix() {
		return core.ErrScopeMismatch
	}
	if s.Validate() != nil || evm.ValidateSelection(s.Selection) != nil || (s.BackendID != wallet.LocalHDBackendID && s.BackendID != wallet.MPCBackendID) || s.Scheme != evm.DerivationScheme {
		return core.ErrInvalidArgument
	}
	return nil
}
func canonicalEVMAddress(s string) bool { _, e := evm.ParseCanonicalAddress(s); return e == nil }

func checkAddressRoot(ctx context.Context, tx *sql.Tx, s address.Scope, write bool) error {
	if err := validateAddressScope(s); err != nil {
		return err
	}
	p, e := requireInstance(ctx, tx, s.Wallet.InstanceID)
	if e != nil {
		return e
	}
	w, e := readWallet(ctx, tx, s.Wallet, p)
	if e != nil {
		return e
	}
	if s.BackendID == wallet.MPCBackendID {
		if p.NodeRole != core.RoleLocal || w.Mode != core.WalletMPC2of2 || write && w.State != core.WalletActive {
			return core.ErrScopeMismatch
		}
		r, v, e := readActiveMPC(ctx, tx, s.Wallet)
		if e != nil {
			return e
		}
		if r.Descriptor.Scope.KeyRef != s.KeyRef || v.Public.RootIdentityHash() != s.RootIdentityHash {
			return core.ErrScopeMismatch
		}
		return nil
	}
	if p.NodeRole != core.RoleLocal || w.Mode != core.WalletLocalHD {
		return core.ErrScopeMismatch
	}
	if write && (w.State == core.WalletCreatePending || w.ValidateKeyAccess() != nil) {
		return core.ErrInvalidTransition
	}
	root, e := readHDRoot(ctx, tx, s.Wallet)
	if e != nil {
		return e
	}
	h, e := root.Root.Hash()
	if e != nil {
		return e
	}
	if root.Creation.Binding.KeyRef != s.KeyRef || root.BackendID != s.BackendID || h != s.RootIdentityHash {
		return core.ErrScopeMismatch
	}
	return nil
}
func scanAddress(ctx context.Context, tx *sql.Tx, row rowScanner) (v address.Record, err error) {
	var prefix, path, created string
	var root, hash, pub, config []byte
	var rules, index, version int64
	err = row.Scan(&v.Ref.Wallet.InstanceID, &v.Ref.Wallet.WalletID, &v.Ref.AddressID, &v.OperationID, &v.Scope.Selection.Chain.Namespace, &v.Scope.Selection.Chain.Reference, &v.Scope.Selection.Profile.ID, &rules, &v.Scope.KeyRef, &root, &v.Scope.BackendID, &v.Scope.Scheme, &prefix, &hash, &index, &path, &pub, &v.NormalizedAddress, &v.State, &version, &created)
	if err != nil {
		return address.Record{}, rowError(err)
	}
	if len(root) != 32 || len(hash) != 32 || len(pub) != 33 || rules != 1 || index < 0 || index > int64(wallet.MaxDerivationIndex) || version != 1 {
		return address.Record{}, core.ErrStorageFailure
	}
	if v.Scope.BackendID == wallet.MPCBackendID {
		err = tx.QueryRowContext(ctx, "SELECT active_config_id FROM wallet_addresses WHERE instance_id=? AND wallet_id=? AND address_id=?", v.Ref.Wallet.InstanceID, v.Ref.Wallet.WalletID, v.Ref.AddressID).Scan(&config)
		if err != nil {
			return address.Record{}, rowError(err)
		}
		if len(config) != 32 {
			return address.Record{}, core.ErrStorageFailure
		}
		copy(v.ConfigID[:], config)
	}
	v.Scope.Wallet = v.Ref.Wallet
	v.Scope.Selection.Profile.RulesVersion = uint32(rules)
	copy(v.Scope.RootIdentityHash[:], root)
	copy(v.PublicKey[:], pub)
	v.Index = uint32(index)
	v.Version = core.StateVersion(version)
	v.Scope.Prefix, err = wallet.ParseDerivationPath(prefix)
	if err != nil {
		return address.Record{}, core.ErrStorageFailure
	}
	v.Path, err = wallet.ParseDerivationPath(path)
	if err != nil {
		return address.Record{}, core.ErrStorageFailure
	}
	v.CreatedAt, err = storedTime(created)
	if err != nil {
		return address.Record{}, core.ErrStorageFailure
	}
	h, e := v.Scope.Hash()
	if e != nil || !bytes.Equal(h[:], hash) || v.Validate() != nil || validateAddressScope(v.Scope) != nil || !canonicalEVMAddress(v.NormalizedAddress) {
		return address.Record{}, core.ErrStorageFailure
	}
	return v, nil
}

func readAddressOperation(ctx context.Context, tx *sql.Tx, id core.InstanceID, op core.OperationID) (address.Record, error) {
	return scanAddress(ctx, tx, tx.QueryRowContext(ctx, "SELECT "+addressColumns+" FROM main.wallet_addresses WHERE instance_id=? AND operation_id=?", id, op))
}
func (r *addressRepository) GetByOperation(ctx context.Context, id core.InstanceID, op core.OperationID) (out address.Record, err error) {
	err = r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if !id.Valid() || !op.Valid() {
			return core.ErrInvalidArgument
		}
		if _, e := requireInstance(ctx, tx, id); e != nil {
			return e
		}
		var e error
		out, e = readAddressOperation(ctx, tx, id, op)
		if e != nil {
			return e
		}
		return checkAddressRoot(ctx, tx, out.Scope, false)
	})
	if err != nil {
		return address.Record{}, err
	}
	return out, nil
}
func (r *addressRepository) Get(ctx context.Context, ref address.Ref) (out address.Record, err error) {
	err = r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if ref.Validate() != nil {
			return core.ErrInvalidArgument
		}
		if _, e := requireInstance(ctx, tx, ref.Wallet.InstanceID); e != nil {
			return e
		}
		var e error
		out, e = scanAddress(ctx, tx, tx.QueryRowContext(ctx, "SELECT "+addressColumns+" FROM main.wallet_addresses WHERE instance_id=? AND wallet_id=? AND address_id=?", ref.Wallet.InstanceID, ref.Wallet.WalletID, ref.AddressID))
		if e != nil {
			return e
		}
		return checkAddressRoot(ctx, tx, out.Scope, false)
	})
	if err != nil {
		return address.Record{}, err
	}
	return out, nil
}
func (r *addressRepository) FindByAddress(ctx context.Context, id core.InstanceID, c chain.Ref, normalized string) (out address.Record, err error) {
	err = r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if !id.Valid() || evm.ValidateChain(c) != nil || !canonicalEVMAddress(normalized) {
			return core.ErrInvalidArgument
		}
		if _, e := requireInstance(ctx, tx, id); e != nil {
			return e
		}
		var e error
		out, e = scanAddress(ctx, tx, tx.QueryRowContext(ctx, "SELECT "+addressColumns+" FROM main.wallet_addresses WHERE instance_id=? AND chain_namespace=? AND chain_id=? AND normalized_address=?", id, c.Namespace, c.Reference, normalized))
		if e != nil {
			return e
		}
		return checkAddressRoot(ctx, tx, out.Scope, false)
	})
	if err != nil {
		return address.Record{}, err
	}
	return out, nil
}
func (r *addressRepository) List(ctx context.Context, ref core.WalletRef, page model.PageRequest) (out []address.Record, err error) {
	return r.list(ctx, ref, chain.Ref{}, page)
}
func (r *addressRepository) ListChain(ctx context.Context, ref core.WalletRef, network chain.Ref, page model.PageRequest) ([]address.Record, error) {
	if evm.ValidateChain(network) != nil {
		return nil, core.ErrInvalidArgument
	}
	return r.list(ctx, ref, network, page)
}
func (r *addressRepository) list(ctx context.Context, ref core.WalletRef, network chain.Ref, page model.PageRequest) (out []address.Record, err error) {
	err = r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if ref.Validate() != nil || page.Validate() != nil {
			return core.ErrInvalidArgument
		}
		p, e := requireInstance(ctx, tx, ref.InstanceID)
		if e != nil {
			return e
		}
		if _, e = readWallet(ctx, tx, ref, p); e != nil {
			return e
		}
		query := "SELECT " + addressColumns + " FROM main.wallet_addresses WHERE instance_id=? AND wallet_id=? AND address_id>?"
		args := []any{ref.InstanceID, ref.WalletID, page.AfterID}
		if network.Namespace != "" {
			query += " AND chain_namespace=? AND chain_id=?"
			args = append(args, network.Namespace, network.Reference)
		}
		rows, e := tx.QueryContext(ctx, query+" ORDER BY address_id LIMIT ?", append(args, page.Limit)...)
		if e != nil {
			return e
		}
		defer rows.Close()
		for rows.Next() {
			v, e := scanAddress(ctx, tx, rows)
			if e != nil {
				return e
			}
			out = append(out, v)
		}
		if e = rows.Err(); e != nil {
			return e
		}
		if e = rows.Close(); e != nil {
			return e
		}
		for _, v := range out {
			if e = checkAddressRoot(ctx, tx, v.Scope, false); e != nil {
				return e
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}
func readAddressCursor(ctx context.Context, tx *sql.Tx, s address.Scope) (v address.Cursor, err error) {
	v.Scope = s
	h, e := s.Hash()
	if e != nil {
		return v, e
	}
	var next, version int64
	var id core.WalletID
	e = tx.QueryRowContext(ctx, "SELECT wallet_id,next_index,version FROM main.address_derivation_cursors WHERE instance_id=? AND scope_hash=?", s.Wallet.InstanceID, h[:]).Scan(&id, &next, &version)
	if errors.Is(e, sql.ErrNoRows) {
		return v, nil
	}
	if e != nil {
		return v, e
	}
	if next < 1 || id != s.Wallet.WalletID || version != next {
		return v, core.ErrStorageFailure
	}
	v.Next = uint64(next)
	v.Version = core.StateVersion(version)
	if v.Validate() != nil {
		return address.Cursor{}, core.ErrStorageFailure
	}
	return v, nil
}
func (r *addressRepository) Cursor(ctx context.Context, s address.Scope) (out address.Cursor, err error) {
	err = r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if e := checkAddressRoot(ctx, tx, s, true); e != nil {
			return e
		}
		var e error
		out, e = readAddressCursor(ctx, tx, s)
		return e
	})
	if err != nil {
		return address.Cursor{}, err
	}
	return out, nil
}
func (r *addressRepository) Create(ctx context.Context, expected address.Cursor, v address.Record) error {
	return r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if expected.Validate() != nil || v.Validate() != nil || expected.Scope != v.Scope || uint64(v.Index) != expected.Next || !canonicalEVMAddress(v.NormalizedAddress) {
			return core.ErrInvalidArgument
		}
		if e := checkAddressRoot(ctx, tx, v.Scope, true); e != nil {
			return e
		}
		old, e := readAddressOperation(ctx, tx, v.Ref.Wallet.InstanceID, v.OperationID)
		if e == nil {
			if old.Scope != v.Scope {
				return core.ErrIdempotencyConflict
			}
			return core.ErrAlreadyExists
		}
		if !errors.Is(e, core.ErrNotFound) {
			return e
		}
		cursor, e := readAddressCursor(ctx, tx, v.Scope)
		if e != nil {
			return e
		}
		if cursor != expected {
			return core.ErrVersionConflict
		}
		h, _ := v.Scope.Hash()
		columns := addressColumns
		values := []any{v.Ref.Wallet.InstanceID, v.Ref.Wallet.WalletID, v.Ref.AddressID, v.OperationID, v.Scope.Selection.Chain.Namespace, v.Scope.Selection.Chain.Reference, v.Scope.Selection.Profile.ID, v.Scope.Selection.Profile.RulesVersion, v.Scope.KeyRef, v.Scope.RootIdentityHash[:], v.Scope.BackendID, v.Scope.Scheme, v.Scope.Prefix.String(), h[:], v.Index, v.Path.String(), v.PublicKey[:], v.NormalizedAddress, v.State, int64(v.Version), v.CreatedAt.UTC().Format(businessTimeLayout)}
		if v.Scope.BackendID == wallet.MPCBackendID {
			_, mat, e := readActiveMPC(ctx, tx, v.Ref.Wallet)
			if e != nil {
				return e
			}
			if mat.Config != v.ConfigID {
				return core.ErrVersionConflict
			}
			columns += ",active_config_id"
			values = append(values, v.ConfigID[:])
		}
		marks := strings.TrimSuffix(strings.Repeat("?,", len(values)), ",")
		result, e := tx.ExecContext(ctx, "INSERT INTO main.wallet_addresses ("+columns+") VALUES("+marks+")", values...)
		if e != nil {
			return insertError(e)
		}
		if e = exactlyOne(result); e != nil {
			return core.ErrStorageFailure
		}
		// No expected business rejection is allowed after the first write: failures
		// poison the UOW even if a caller accidentally ignores Create's error.
		if expected.Version == 0 {
			result, e = tx.ExecContext(ctx, "INSERT INTO main.address_derivation_cursors(instance_id,scope_hash,wallet_id,next_index,version) VALUES(?,?,?,?,?)", v.Ref.Wallet.InstanceID, h[:], v.Ref.Wallet.WalletID, expected.Next+1, expected.Next+1)
		} else {
			result, e = tx.ExecContext(ctx, "UPDATE main.address_derivation_cursors SET next_index=?,version=? WHERE instance_id=? AND scope_hash=? AND next_index=? AND version=?", expected.Next+1, expected.Next+1, v.Ref.Wallet.InstanceID, h[:], expected.Next, int64(expected.Version))
		}
		if e != nil {
			return core.ErrStorageFailure
		}
		if exactlyOne(result) != nil {
			return core.ErrStorageFailure
		}
		return nil
	})
}
