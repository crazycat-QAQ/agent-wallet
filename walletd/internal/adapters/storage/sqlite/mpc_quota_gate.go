//go:build linux || darwin

package sqlite

import (
	"context"

	"database/sql"
	"encoding/json"
	"errors"
	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	crypt "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/audit"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
)

func verifyMPCGate(ctx context.Context, tx *sql.Tx, record quota.GateRecord) error {
	q := record.Exposure.Receipt.Request
	if q.Mode != core.WalletMPC2of2 || q.MPC == nil || record.Validate() != nil {
		return core.ErrStorageFailure
	}
	entry, e := readQuotaEntry(ctx, tx, q.Ref)
	if e != nil || (entry.State != quota.Exposed && entry.State != quota.Settled) || !quota.SameReservation(entry, record.Exposure.Receipt.Reservation) || entry.State == quota.Exposed && !entry.UpdatedAt.Equal(record.Exposure.Receipt.LockedAt) {
		return core.ErrStorageFailure
	}
	if e = verifyMPCQuota(ctx, tx, record.Exposure.Receipt.Reservation); e != nil {
		return e
	}
	peer, e := readPeerRecord(ctx, tx, q.Ref.Wallet.InstanceID, peering.SpendAuthorization, q.Ref.RequestID)
	if e != nil || quota.Hash(peer.Proof.Message.Header.BodyHash) != q.AuthorizationHash {
		return core.ErrStorageFailure
	}
	session, e := readMPC(ctx, tx, q.MPC.SessionID)
	if e != nil || session.Record.DescriptorHash != identity.MessageDigest(q.MPC.Hash) || hexConfig(q.MPC.ActiveConfigID) == "" {
		return core.ErrStorageFailure
	}
	jh, e := quotaGateJournal(ctx, tx, q.Ref, core.RolePolicy, audit.ExposureLocked, "gate", record.Exposure.Receipt.Sequence, [32]byte(record.ExposureHash))
	if e != nil || jh != record.JournalHash {
		return core.ErrStorageFailure
	}
	return nil
}

func hexConfig(id string) string {
	if len(id) != 64 {
		return ""
	}
	return id
}

func (r *quotaRepository) LockMPC(ctx context.Context, expected quota.Head, signed quota.SignedExposure) (out quota.GateRecord, err error) {
	err = r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if err := r.scope.checkSigning(core.RolePolicy); err != nil {
			return err
		}
		if signed.Validate() != nil || expected.Validate() != nil {
			return core.ErrInvalidArgument
		}
		receipt := signed.Receipt
		q := receipt.Request
		if q.Mode != core.WalletMPC2of2 || q.MPC == nil || expected.Scope != quota.ScopeOf(q.Ref) || receipt.Sequence != expected.Version+1 || q.Ref.Wallet.InstanceID != expected.Scope.Wallet.InstanceID {
			return core.ErrScopeMismatch
		}
		if _, e := readGateRecord(ctx, tx, q.Ref); e == nil {
			return core.ErrAlreadyExists
		} else if !errors.Is(e, core.ErrNotFound) {
			return e
		}
		host, e := requireInstance(ctx, tx, q.Ref.Wallet.InstanceID)
		if e != nil {
			return e
		}
		if host.NodeRole != core.RolePolicy {
			return core.ErrScopeMismatch
		}
		snap, e := readQuotaSnapshot(ctx, tx, expected.Scope)
		if e != nil || !sameQuotaHead(expected, snap.Head) {
			if e != nil {
				return e
			}
			return core.ErrVersionConflict
		}
		entry, e := readQuotaEntry(ctx, tx, q.Ref)
		if e != nil {
			return e
		}
		if entry.State != quota.Reserved || !quota.SameReservation(entry, receipt.Reservation) || !receipt.LockedAt.Before(entry.ValidUntil) || receipt.LockedAt.Before(entry.CreatedAt) {
			return core.ErrInvalidTransition
		}
		if e = verifyMPCQuota(ctx, tx, entry); e != nil {
			return e
		}
		peer, e := readPeerRecord(ctx, tx, q.Ref.Wallet.InstanceID, peering.SpendAuthorization, q.Ref.RequestID)
		if e != nil || quota.Hash(peer.Proof.Message.Header.BodyHash) != q.AuthorizationHash {
			return core.ErrSigningInputMismatch
		}
		w, e := readWallet(ctx, tx, q.Ref.Wallet, host)
		if e != nil || !(w.State == core.WalletActive && entry.Source != quota.SourceRecoveryCancel || w.State == core.WalletRecoveryLocked && entry.Source == quota.SourceRecoveryCancel) || w.Mode != core.WalletMPC2of2 {
			return core.ErrAuthorizationDenied
		}
		chain := audit.Chain{Environment: q.Ref.Environment, Wallet: q.Ref.Wallet, Actor: core.RolePolicy}
		key, e := criticalAuthority(ctx, tx, chain, receipt.Authority.DeviceID, receipt.Authority.Version, true)
		if e != nil {
			return e
		}
		codec, _ := canonical.NewExposureCodec()
		sig, _ := crypt.NewExposureSignatures(codec)
		if e = sig.VerifyExposure(ctx, key, signed); e != nil {
			return e
		}
		raw, e := codec.EncodeSignedExposure(signed)
		if e != nil {
			return e
		}
		hash, e := codec.HashSignedExposure(signed)
		if e != nil {
			return e
		}
		jh, e := quotaGateJournal(ctx, tx, q.Ref, core.RolePolicy, audit.ExposureLocked, "gate", receipt.Sequence, [32]byte(hash))
		if e != nil {
			return e
		}
		next := entry.Clone()
		next.State = quota.Exposed
		next.Version++
		next.UpdatedAt = receipt.LockedAt
		if entry.ValidateUpdate(next) != nil {
			return core.ErrInvalidTransition
		}
		encoded, e := json.Marshal(next)
		if e != nil {
			return e
		}
		if e = writeQuotaHead(ctx, tx, expected, receipt.LockedAt, false); e != nil {
			return e
		}
		result, e := tx.ExecContext(ctx, "UPDATE main.mpc_quota_entries SET state=?,version=?,encoded=? WHERE instance_id=? AND request_id=? AND state=? AND version=?", next.State, int64(next.Version), encoded, q.Ref.Wallet.InstanceID, q.Ref.RequestID, entry.State, int64(entry.Version))
		if e != nil || exactlyOne(result) != nil {
			return core.ErrStorageFailure
		}
		if _, e = tx.ExecContext(ctx, "INSERT INTO main.mpc_exposure_receipts(instance_id,request_id,wallet_id,attempt_id,receipt_hash,encoded) VALUES(?,?,?,?,?,?)", q.Ref.Wallet.InstanceID, q.Ref.RequestID, q.Ref.Wallet.WalletID, q.SigningAttemptID, hash[:], raw); e != nil {
			return core.ErrStorageFailure
		}
		if _, e = tx.ExecContext(ctx, "INSERT INTO main.mpc_signing_gate_records(instance_id,attempt_id,request_id,event_id,exposure_hash,journal_hash,version) VALUES(?,?,?,?,?,?,1)", q.Ref.Wallet.InstanceID, q.SigningAttemptID, q.Ref.RequestID, quota.EventID(q.Ref, "gate"), hash[:], jh[:]); e != nil {
			return core.ErrStorageFailure
		}
		out = quota.GateRecord{Exposure: signed, ExposureHash: hash, JournalHash: jh, Version: 1}
		return verifyMPCGate(ctx, tx, out)
	})
	if err != nil {
		return quota.GateRecord{}, err
	}
	return out, nil
}
