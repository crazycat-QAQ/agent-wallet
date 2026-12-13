//go:build linux || darwin

package sqlite

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"errors"
	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	audit "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/audit"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	quota "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/reconciliation"
)

type reconciliationRepository struct{ scope *transactionScope }

func nonceArgs(a evm.NonceAccount, n evm.Nonce) []any {
	s, _ := a.Address.Hex()
	value, _ := n.Uint64()
	return []any{a.InstanceID, a.Chain.Namespace, a.Chain.Reference, s, nonceInteger(value)}
}
func readFinalization(ctx context.Context, tx *sql.Tx, a evm.NonceAccount, n evm.Nonce) (out model.FinalizedRecord, err error) {
	if a.Validate() != nil || n.Validate() != nil {
		return out, core.ErrInvalidArgument
	}
	if _, e := nonceOwner(ctx, tx, a, false); e != nil {
		return out, e
	}
	var wallet, anchor, event, at string
	var generation, version, external int64
	var hash, raw []byte
	e := tx.QueryRowContext(ctx, "SELECT wallet_id,anchor_request_id,generation,slot_version,record_hash,encoded,event_id,external,accepted_at FROM main.nonce_finalizations WHERE instance_id=? AND chain_namespace=? AND chain_id=? AND normalized_address=? AND nonce=?", nonceArgs(a, n)...).Scan(&wallet, &anchor, &generation, &version, &hash, &raw, &event, &external, &at)
	if e != nil {
		return out, rowError(e)
	}
	c, _ := canonical.NewReconciliationCodec()
	out.Body, e = c.DecodeFinality(raw)
	if e != nil || len(hash) != 32 || out.Body.Slot.Account != a || out.Body.Anchor.RequestID != anchor || string(out.Body.Anchor.Wallet.WalletID) != wallet || int64(out.Body.Slot.Generation) != generation || out.Body.SlotVersion+1 != core.StateVersion(version) || out.Body.AcceptedAt.UTC().Format(businessTimeLayout) != at || (out.Body.Winner == nil) != (external == 1) {
		return model.FinalizedRecord{}, core.ErrStorageFailure
	}
	nn, _ := n.Uint64()
	if out.Body.Slot.Nonce != nn {
		return model.FinalizedRecord{}, core.ErrStorageFailure
	}
	h, e := c.HashFinality(out.Body)
	if e != nil || !bytes.Equal(hash, h[:]) {
		return model.FinalizedRecord{}, core.ErrStorageFailure
	}
	out.Hash = h
	ref := out.Body.QueryRef
	ref.RequestID = anchor
	if event != quota.EventID(ref, "nonce-finalized") {
		return model.FinalizedRecord{}, core.ErrStorageFailure
	}
	out.Device, e = readJournal(ctx, tx, audit.Chain{Environment: a.Environment, Wallet: out.Body.Anchor.Wallet, Actor: core.RoleLocal}, event)
	if e != nil || out.Device.Record.Fact != (audit.Fact{Kind: audit.Settled, SubjectID: anchor, Version: out.Body.SlotVersion + 1, StateHash: h}) || out.Validate() != nil {
		return model.FinalizedRecord{}, core.ErrStorageFailure
	}
	return out, nil
}
func (r *reconciliationRepository) Finalized(ctx context.Context, a evm.NonceAccount, n evm.Nonce) (out model.FinalizedRecord, err error) {
	err = r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		var e error
		out, e = readFinalization(ctx, tx, a, n)
		return e
	})
	if err != nil {
		return model.FinalizedRecord{}, err
	}
	return
}
func readFinalityResolution(ctx context.Context, tx *sql.Tx, entry quota.Entry) (bool, error) {
	var hash []byte
	var ns, id, address, disposition string
	var nonce []byte
	e := tx.QueryRowContext(ctx, "SELECT record_hash,chain_namespace,chain_id,normalized_address,nonce,disposition FROM main.nonce_group_resolutions WHERE instance_id=? AND request_id=?", entry.Ref.Wallet.InstanceID, entry.Ref.RequestID).Scan(&hash, &ns, &id, &address, &nonce, &disposition)
	if errors.Is(e, sql.ErrNoRows) {
		return false, nil
	}
	if e != nil {
		return false, e
	}
	if len(hash) != 32 || len(nonce) != 8 {
		return true, core.ErrStorageFailure
	}
	expectedAddress, _ := entry.Slot.Account.Address.Hex()
	if ns != entry.Slot.Account.Chain.Namespace || id != entry.Slot.Account.Chain.Reference || address != expectedAddress || !bytes.Equal(nonce, nonceInteger(entry.Slot.Nonce)) {
		return true, core.ErrStorageFailure
	}
	n, _ := evm.NewNonce(entry.Slot.Nonce)
	record, e := readFinalization(ctx, tx, entry.Slot.Account, n)
	if e != nil || !bytes.Equal(hash, record.Hash[:]) || record.Body.Winner == nil || record.Body.Slot != entry.Slot {
		return true, core.ErrStorageFailure
	}
	var resolution *model.Resolution
	for _, r := range record.Body.Resolutions {
		if r.Ref == entry.Ref {
			x := r
			resolution = &x
			break
		}
	}
	if resolution == nil || string(resolution.Disposition) != disposition {
		return true, core.ErrStorageFailure
	}
	switch resolution.Disposition {
	case model.Executed, model.Superseded:
		if entry.State != quota.Settled || entry.Version != resolution.PreviousVersion+1 || entry.Settlement == nil || entry.Settlement.EvidenceHash != record.Hash || !entry.Settlement.FinalizedAt.Equal(record.Body.AcceptedAt) || !entry.UpdatedAt.Equal(record.Body.AcceptedAt) {
			return true, core.ErrStorageFailure
		}
		if resolution.Disposition == model.Executed {
			if entry.Settlement.Superseded || entry.Settlement.Success != record.Body.EVM.Success || entry.Settlement.ActualGas != record.Body.EVM.ActualGas {
				return true, core.ErrStorageFailure
			}
		} else if !entry.Settlement.Superseded || entry.Settlement.Success || !entry.Settlement.ActualGas.IsZero() {
			return true, core.ErrStorageFailure
		}
	case model.UnsignedSuperseded:
		if entry.State != quota.Released || entry.Version != resolution.PreviousVersion+1 || !entry.UpdatedAt.Equal(record.Body.AcceptedAt) {
			return true, core.ErrStorageFailure
		}
	case model.AlreadySettled:
		if entry.State != quota.Settled || entry.Version != resolution.PreviousVersion {
			return true, core.ErrStorageFailure
		}
		return false, nil
	case model.AlreadyReleased:
		if entry.State != quota.Released || entry.Version != resolution.PreviousVersion {
			return true, core.ErrStorageFailure
		}
		return false, nil
	default:
		return true, core.ErrStorageFailure
	}
	return true, nil
}
func projectNonceFinality(ctx context.Context, tx *sql.Tx, s evm.NonceSlot) (evm.NonceSlot, error) {
	f, e := readFinalization(ctx, tx, s.Account, s.Nonce)
	if errors.Is(e, core.ErrNotFound) {
		return s, nil
	}
	if e != nil {
		return evm.NonceSlot{}, e
	}
	if f.Body.Slot.Generation != s.Generation || f.Body.Anchor != s.Lease || f.Body.SlotVersion+1 != s.Version {
		return evm.NonceSlot{}, core.ErrStorageFailure
	}
	s.State = evm.NonceFinalized
	return s, nil
}
func finalizedOutstanding(ctx context.Context, tx *sql.Tx, a evm.NonceAccount) (uint64, error) {
	normalized, _ := a.Address.Hex()
	rows, e := tx.QueryContext(ctx, "SELECT f.nonce,s.state FROM main.nonce_finalizations f JOIN main.nonce_slots s ON s.instance_id=f.instance_id AND s.chain_namespace=f.chain_namespace AND s.chain_id=f.chain_id AND s.normalized_address=f.normalized_address AND s.nonce=f.nonce WHERE f.instance_id=? AND f.chain_namespace=? AND f.chain_id=? AND f.normalized_address=? LIMIT 100001", a.InstanceID, a.Chain.Namespace, a.Chain.Reference, normalized)
	if e != nil {
		return 0, e
	}
	var values []struct {
		raw   []byte
		state string
	}
	for rows.Next() {
		var v struct {
			raw   []byte
			state string
		}
		if e = rows.Scan(&v.raw, &v.state); e != nil {
			_ = rows.Close()
			return 0, e
		}
		values = append(values, v)
	}
	e = rows.Err()
	_ = rows.Close()
	if e != nil || len(values) > 100000 {
		return 0, core.ErrStorageFailure
	}
	var count uint64
	for _, v := range values {
		if len(v.raw) != 8 {
			return 0, core.ErrStorageFailure
		}
		n, _ := evm.NewNonce(binary.BigEndian.Uint64(v.raw))
		if _, e := readFinalization(ctx, tx, a, n); e != nil {
			return 0, e
		}
		if v.state == string(evm.NonceReserved) {
			count++
		}
	}
	return count, nil
}
func readObservation(ctx context.Context, tx *sql.Tx, a evm.NonceAccount, n evm.Nonce) (out model.Observation, err error) {
	var generation int64
	var hash, raw []byte
	e := tx.QueryRowContext(ctx, "SELECT generation,observation_hash,encoded FROM main.chain_observation_snapshots WHERE instance_id=? AND chain_namespace=? AND chain_id=? AND normalized_address=? AND nonce=?", nonceArgs(a, n)...).Scan(&generation, &hash, &raw)
	if e != nil {
		return out, rowError(e)
	}
	c, _ := canonical.NewReconciliationCodec()
	out, e = c.DecodeObservation(raw)
	if e != nil || out.Slot.Account != a || int64(out.Slot.Generation) != generation || len(hash) != 32 {
		return model.Observation{}, core.ErrStorageFailure
	}
	value, _ := n.Uint64()
	h, e := c.HashObservation(out)
	if e != nil || !bytes.Equal(hash, h[:]) || out.Slot.Nonce != value {
		return model.Observation{}, core.ErrStorageFailure
	}
	return out, nil
}
func (r *reconciliationRepository) Latest(ctx context.Context, a evm.NonceAccount, n evm.Nonce) (out model.Observation, err error) {
	err = r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if _, e := nonceOwner(ctx, tx, a, false); e != nil {
			return e
		}
		var e error
		out, e = readObservation(ctx, tx, a, n)
		return e
	})
	if err != nil {
		return model.Observation{}, err
	}
	return
}
func (r *reconciliationRepository) Observe(ctx context.Context, o model.Observation) error {
	return r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if o.Validate() != nil {
			return core.ErrInvalidArgument
		}
		n, _ := evm.NewNonce(o.Slot.Nonce)
		slot, e := readNonceSlot(ctx, tx, o.Slot.Account, n)
		if e != nil {
			return e
		}
		if slot.Lease != o.Anchor || slot.Generation != o.Slot.Generation || slot.State == evm.NonceFinalized {
			return core.ErrVersionConflict
		}
		old, e := readObservation(ctx, tx, o.Slot.Account, n)
		// Keep the finalized contradiction available across transient RPC failures.
		if e == nil && old.Slot == o.Slot && old.FeeConflict.Valid() && o.State == evm.EvidenceUnknown && o.FeeConflict == (evm.HistoricalFeeConflict{}) {
			return nil
		}
		if e == nil && o.ObservedAt.Before(old.ObservedAt) {
			return core.ErrVersionConflict
		}
		if e != nil && !errors.Is(e, core.ErrNotFound) {
			return e
		}
		c, _ := canonical.NewReconciliationCodec()
		raw, e := c.EncodeObservation(o)
		if e != nil {
			return e
		}
		hash, e := c.HashObservation(o)
		if e != nil {
			return e
		}
		args := nonceArgs(o.Slot.Account, n)
		args = append(args, int64(o.Slot.Generation), hash[:], raw)
		_, e = tx.ExecContext(ctx, "INSERT INTO main.chain_observation_snapshots(instance_id,chain_namespace,chain_id,normalized_address,nonce,generation,observation_hash,encoded) VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(instance_id,chain_namespace,chain_id,normalized_address,nonce) DO UPDATE SET generation=excluded.generation,observation_hash=excluded.observation_hash,encoded=excluded.encoded", args...)
		if e != nil {
			return core.ErrStorageFailure
		}
		return nil
	})
}
func quarantineAccount(ctx context.Context, tx *sql.Tx, a evm.NonceAccount, reason string) error {
	if reason != "EXTERNAL_EXECUTION_UNACCOUNTED" && reason != "FINALITY_CONTRADICTION" {
		return core.ErrInvalidArgument
	}
	address, _ := a.Address.Hex()
	_, e := tx.ExecContext(ctx, "INSERT INTO main.nonce_account_quarantines(instance_id,chain_namespace,chain_id,normalized_address,reason) VALUES(?,?,?,?,?) ON CONFLICT(instance_id,chain_namespace,chain_id,normalized_address) DO UPDATE SET reason=CASE WHEN reason='FINALITY_CONTRADICTION' THEN reason ELSE excluded.reason END", a.InstanceID, a.Chain.Namespace, a.Chain.Reference, address, reason)
	if e != nil {
		return core.ErrStorageFailure
	}
	return nil
}
func (r *reconciliationRepository) Quarantine(ctx context.Context, a evm.NonceAccount, reason string) error {
	return r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if _, e := nonceOwner(ctx, tx, a, false); e != nil {
			return e
		}
		return quarantineAccount(ctx, tx, a, reason)
	})
}
func (r *reconciliationRepository) Finalize(ctx context.Context, expected evm.NonceSlot, record model.FinalizedRecord) error {
	return r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		f := record.Body
		if expected.Validate() != nil || record.Validate() != nil {
			return core.ErrInvalidArgument
		}
		slot, e := readNonceSlot(ctx, tx, expected.Account, expected.Nonce)
		if e != nil {
			return e
		}
		old, e := readFinalization(ctx, tx, expected.Account, expected.Nonce)
		if e == nil {
			if old.Hash != record.Hash {
				return core.ErrIdempotencyConflict
			}
			return nil
		}
		if !errors.Is(e, core.ErrNotFound) {
			return e
		}
		value, _ := slot.Nonce.Uint64()
		if slot != expected || f.Slot != (quota.Slot{Account: slot.Account, Nonce: value, Generation: slot.Generation}) || f.Anchor != slot.Lease || f.SlotVersion != slot.Version {
			return core.ErrVersionConflict
		}
		codec, _ := canonical.NewReconciliationCodec()
		hash, e := codec.HashFinality(f)
		if e != nil || hash != record.Hash {
			return core.ErrStorageFailure
		}
		ref := f.QueryRef
		ref.RequestID = f.Anchor.RequestID
		event := quota.EventID(ref, "nonce-finalized")
		j, e := readJournal(ctx, tx, record.Device.Record.Chain, event)
		if e != nil || j != record.Device || j.Record.Fact.Kind != audit.Settled || j.Record.Fact.StateHash != hash {
			return core.ErrStorageFailure
		}
		snapshot, e := readQuotaSnapshot(ctx, tx, quota.ScopeOf(f.QueryRef))
		if e != nil {
			return e
		}
		if !sameQuotaHead(snapshot.Head, f.QuotaHead) || f.AcceptedAt.Before(snapshot.Head.UpdatedAt) {
			return core.ErrVersionConflict
		}
		var entries []quota.Entry
		for _, entry := range snapshot.Entries {
			if entry.Slot == f.Slot {
				if e = verifyQuotaEntryBinding(ctx, tx, entry); e != nil {
					return e
				}
				entries = append(entries, entry)
			}
		}
		var mutations []quota.Entry
		if f.Winner != nil {
			if len(entries) != len(f.Resolutions) {
				return core.ErrScopeMismatch
			}
			winner := false
			for _, entry := range entries {
				var resolution *model.Resolution
				for _, v := range f.Resolutions {
					if v.Ref == entry.Ref {
						x := v
						resolution = &x
						break
					}
				}
				fingerprint, e := model.EntryHash(entry)
				if e != nil || resolution == nil || resolution.EntryHash != fingerprint || resolution.Previous != entry.State || resolution.PreviousVersion != entry.Version {
					return core.ErrVersionConflict
				}
				isWinner := entry.Ref == *f.Winner
				if isWinner {
					winner = true
					ph, _ := func() ([32]byte, error) {
						p, _ := canonical.NewEVMPlanCodec()
						v, e := p.HashPlan(f.QueryPlan)
						return [32]byte(v), e
					}()
					if ph != [32]byte(entry.Plan.Hash) || f.QueryRef != entry.Ref || entry.State != quota.Exposed && entry.State != quota.Settled || entry.EVM.FeeContract != evm.AdditiveEstimateV1 && quota.Compare(f.EVM.ActualGas, entry.EVM.MaximumGasCost) > 0 {
						return core.ErrScopeMismatch
					}
					spent := quota.Zero()
					if f.EVM.Success {
						spent = entry.EVM.NativeValue
					}
					if spent != f.EVM.OuterValueSpent || entry.EVM.Operation == evm.ERC20Transfer && f.EVM.Success && !f.EVM.TokenTransferProven {
						return core.ErrScopeMismatch
					}
				}
				next := entry.Clone()
				switch entry.State {
				case quota.Exposed:
					want := model.Superseded
					if isWinner {
						want = model.Executed
					}
					if resolution.Disposition != want {
						return core.ErrScopeMismatch
					}
					next.State = quota.Settled
					next.Version++
					next.UpdatedAt = f.AcceptedAt
					next.Settlement = &quota.Settlement{EvidenceHash: hash, FinalizedAt: f.AcceptedAt, ActualGas: quota.Zero(), Superseded: !isWinner}
					if isWinner {
						next.Settlement.Success = f.EVM.Success
						next.Settlement.ActualGas = f.EVM.ActualGas
					}
				case quota.Reserved:
					if isWinner || resolution.Disposition != model.UnsignedSuperseded {
						return core.ErrScopeMismatch
					}
					next.State = quota.Released
					next.Version++
					next.UpdatedAt = f.AcceptedAt
				case quota.Settled:
					if resolution.Disposition != model.AlreadySettled {
						return core.ErrScopeMismatch
					}
				case quota.Released:
					if resolution.Disposition != model.AlreadyReleased {
						return core.ErrScopeMismatch
					}
				default:
					return core.ErrInvalidTransition
				}
				if next.Version != entry.Version {
					if e = entry.ValidateUpdate(next); e != nil {
						return e
					}
					mutations = append(mutations, next)
				}
			}
			if !winner {
				return core.ErrScopeMismatch
			}
		}
		if len(mutations) > 0 {
			if uint64(snapshot.Head.Version) > core.MaxVersion-uint64(len(mutations)) {
				return core.ErrInvalidTransition
			}
			result, e := tx.ExecContext(ctx, "UPDATE main.quota_heads SET version=version+?,updated_at=? WHERE instance_id=? AND wallet_id=? AND version=? AND entry_count=?", len(mutations), f.AcceptedAt.UTC().Format(businessTimeLayout), f.Anchor.Wallet.InstanceID, f.Anchor.Wallet.WalletID, int64(snapshot.Head.Version), snapshot.Head.Count)
			if e != nil || exactlyOne(result) != nil {
				return core.ErrStorageFailure
			}
			for _, entry := range mutations {
				table := "quota_entries"
				if entry.Source != "" {
					table = "quota_variant_entries"
				}
				raw, e := json.Marshal(entry)
				if e != nil {
					return core.ErrStorageFailure
				}
				result, e := tx.ExecContext(ctx, "UPDATE main."+table+" SET state=?,version=?,encoded=? WHERE instance_id=? AND request_id=? AND version=?", entry.State, int64(entry.Version), raw, entry.Ref.Wallet.InstanceID, entry.Ref.RequestID, int64(entry.Version-1))
				if e != nil || exactlyOne(result) != nil {
					return core.ErrStorageFailure
				}
			}
		}
		raw, e := codec.EncodeFinality(f)
		if e != nil {
			return core.ErrStorageFailure
		}
		args := nonceArgs(f.Slot.Account, expected.Nonce)
		args = append(args, f.Anchor.Wallet.WalletID, f.Anchor.RequestID, int64(f.Slot.Generation), int64(f.SlotVersion+1), hash[:], raw, event, f.Winner == nil, f.AcceptedAt.UTC().Format(businessTimeLayout))
		_, e = tx.ExecContext(ctx, "INSERT INTO main.nonce_finalizations(instance_id,chain_namespace,chain_id,normalized_address,nonce,wallet_id,anchor_request_id,generation,slot_version,record_hash,encoded,event_id,external,accepted_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)", args...)
		if e != nil {
			return core.ErrStorageFailure
		}
		for _, resolution := range f.Resolutions {
			address, _ := f.Slot.Account.Address.Hex()
			_, e = tx.ExecContext(ctx, "INSERT INTO main.nonce_group_resolutions(instance_id,request_id,record_hash,chain_namespace,chain_id,normalized_address,nonce,disposition) VALUES(?,?,?,?,?,?,?,?)", resolution.Ref.Wallet.InstanceID, resolution.Ref.RequestID, hash[:], f.Slot.Account.Chain.Namespace, f.Slot.Account.Chain.Reference, address, nonceInteger(f.Slot.Nonce), resolution.Disposition)
			if e != nil {
				return core.ErrStorageFailure
			}
		}
		args = nonceArgs(f.Slot.Account, expected.Nonce)
		args = append(args, f.Anchor.RequestID, int64(f.Slot.Generation), int64(expected.Version))
		result, e := tx.ExecContext(ctx, "UPDATE main.nonce_slots SET version=version+1 WHERE instance_id=? AND chain_namespace=? AND chain_id=? AND normalized_address=? AND nonce=? AND request_id=? AND generation=? AND version=?", args...)
		if e != nil || exactlyOne(result) != nil {
			return core.ErrStorageFailure
		}
		cursor, e := readNonceCursorWithoutFinality(ctx, tx, f.Slot.Account)
		if e != nil {
			return core.ErrStorageFailure
		}
		address, _ := f.Slot.Account.Address.Hex()
		result, e = tx.ExecContext(ctx, "UPDATE main.nonce_accounts_v2 SET version=version+1 WHERE instance_id=? AND chain_namespace=? AND chain_id=? AND normalized_address=? AND version=?", f.Slot.Account.InstanceID, f.Slot.Account.Chain.Namespace, f.Slot.Account.Chain.Reference, address, int64(cursor.Version))
		if e != nil || exactlyOne(result) != nil {
			return core.ErrStorageFailure
		}
		if f.Winner == nil {
			if e = quarantineAccount(ctx, tx, f.Slot.Account, "EXTERNAL_EXECUTION_UNACCOUNTED"); e != nil {
				return core.ErrStorageFailure
			}
		}
		return nil
	})
}

// Finalization already mutated the slot: read its counter directly without
// recursively traversing a partially published marker/ledger projection.
func readNonceCursorWithoutFinality(ctx context.Context, tx *sql.Tx, a evm.NonceAccount) (evm.NonceCursor, error) {
	address, _ := a.Address.Hex()
	var version int64
	e := tx.QueryRowContext(ctx, "SELECT version FROM main.nonce_accounts_v2 WHERE instance_id=? AND chain_namespace=? AND chain_id=? AND normalized_address=?", a.InstanceID, a.Chain.Namespace, a.Chain.Reference, address).Scan(&version)
	return evm.NonceCursor{Account: a, Version: core.StateVersion(version)}, e
}
