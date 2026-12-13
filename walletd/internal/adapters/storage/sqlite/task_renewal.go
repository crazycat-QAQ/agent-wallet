//go:build linux || darwin

package sqlite

import (
	"context"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	crypto "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	p "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	peer "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
)

func verifyRenewal(c context.Context, tx *sql.Tx, host core.InstanceID, t p.TaskRecord, q peer.OwnerRequest, active bool) (p.TaskRenewal, error) {
	var r p.TaskRenewal
	codec, _ := canonical.NewPeeringCodec()
	wire, _ := canonical.New()
	sig, _ := crypto.New(wire)
	hash, e := codec.HashPeerCommand(q.Body)
	if e != nil {
		return r, e
	}
	signing, e := wire.HashOwnerCommand(q.Proof.Message)
	if e != nil {
		return r, e
	}
	r, e = q.Renewal(t.Task, hash, signing)
	if e != nil {
		return r, e
	}
	hdr := q.Proof.Message.Header
	owner, e := getOwner(c, tx, identity.OwnerCredentialRef{InstanceID: host, CredentialVersion: identity.CredentialVersion(hdr.CredentialVersion)})
	if e != nil || owner.Key.KeyID != hdr.KeyID || active && owner.Status != identity.CredentialActive || sig.VerifyOwnerCommand(c, owner.Key.PublicKey, q.Proof) != nil {
		return p.TaskRenewal{}, core.ErrAuthenticationFailed
	}
	// Renewal cannot silently transfer a task between Owner generations.
	if hdr.KeyID != t.Proof.Message.Header.KeyID || hdr.CredentialVersion != t.Proof.Message.Header.CredentialVersion {
		return p.TaskRenewal{}, core.ErrScopeMismatch
	}
	return r, nil
}
func readTaskRenewals(c context.Context, tx *sql.Tx, host core.InstanceID, t p.TaskRecord) (*p.TaskRenewal, error) {
	rows, e := tx.QueryContext(c, "SELECT generation,body,proof FROM owner_task_renewals WHERE instance_id=? AND task_id=? ORDER BY generation", host, t.Task.ID)
	if e != nil {
		return nil, e
	}
	type entry struct {
		generation  uint64
		body, proof []byte
	}
	var entries []entry
	for rows.Next() {
		var v entry
		if e = rows.Scan(&v.generation, &v.body, &v.proof); e != nil {
			rows.Close()
			return nil, e
		}
		entries = append(entries, v)
		if len(entries) > 64 {
			rows.Close()
			return nil, core.ErrStorageFailure
		}
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return nil, e
	}
	codec, _ := canonical.NewPeeringCodec()
	wire, _ := canonical.New()
	previous, until := t.Proof.Message.Header.BodyHash, t.Task.ExpiresAt
	var latest *p.TaskRenewal
	for i, v := range entries {
		body, x := codec.DecodePeerCommand(v.body)
		if x != nil {
			return nil, x
		}
		proof, x := wire.DecodeSignedOwnerCommand(v.proof)
		if x != nil {
			return nil, x
		}
		r, x := verifyRenewal(c, tx, host, t, peer.OwnerRequest{Body: body, Proof: proof}, false)
		if x != nil || r.PreviousGrant != previous || r.From < until || v.generation != uint64(i+1) {
			return nil, core.ErrStorageFailure
		}
		previous, until = r.SigningHash, r.Until
		r.Generation = v.generation
		latest = &r
	}
	return latest, nil
}
func (s *taskStore) Renew(ctx context.Context, host core.InstanceID, input peer.RenewalRequest, now identity.MessageTime) error {
	return s.scope.use(ctx, func(c context.Context, tx *sql.Tx) error {
		id := input.TaskID
		t, e := readTask(c, tx, host, id)
		if e != nil {
			return e
		}
		cmd := peer.Command{Action: peer.TaskRenew, Environment: t.Task.Pair.Environment, Instance: t.Task.Pair.Devices.Local.Instance, PairingID: t.Task.Pair.PairingID, OperationID: core.OperationID(input.NextID), WalletID: t.Task.Wallet.WalletID, Version: t.Task.Wallet.Version}
		cmd.Payload = append([]byte(nil), input.PreviousGrant[:]...)
		var old [32]byte
		if input.PreviousID != "" {
			if len(input.PreviousID) != 64 {
				return core.ErrInvalidArgument
			}
			b, x := hex.DecodeString(input.PreviousID)
			if x != nil {
				return x
			}
			copy(old[:], b)
		}
		cmd.Payload = append(cmd.Payload, old[:]...)
		cmd.Payload = append(cmd.Payload, []byte(id)...)
		if input.IncludeOriginal {
			pair, _ := canonical.NewPairingCodec()
			wire, _ := canonical.New()
			body, x := pair.EncodeOwnerTask(t.Task)
			if x != nil {
				return x
			}
			proof, x := wire.EncodeSignedOwnerCommand(t.Proof)
			if x != nil {
				return x
			}
			cmd.Possession = binary.BigEndian.AppendUint32(nil, uint32(len(body)))
			cmd.Possession = append(cmd.Possession, body...)
			cmd.Possession = append(cmd.Possession, proof...)
		}
		q := peer.OwnerRequest{Body: cmd, Proof: input.Proof}
		r, e := verifyRenewal(c, tx, host, t, q, true)
		if e != nil {
			return e
		}
		previous, until, generation := t.Proof.Message.Header.BodyHash, t.Task.ExpiresAt, uint64(1)
		if t.Renewal != nil {
			if t.Renewal.SigningHash == r.SigningHash {
				return nil
			}
			previous, until, generation = t.Renewal.SigningHash, t.Renewal.Until, t.Renewal.Generation+1
		}
		if now < r.From || now >= r.Until || r.From < until {
			return core.ErrAuthenticationExpired
		}
		if r.PreviousGrant != previous || r.PreviousID != t.SessionID || generation > 64 {
			return core.ErrScopeMismatch
		}
		if t.Task.Kind == p.WalletBind && t.Phase == p.TaskWalletConfirmed {
			return core.ErrInvalidTransition
		}
		var used bool
		e = tx.QueryRowContext(c, `SELECT EXISTS(SELECT 1 FROM mpc_execution_starts x JOIN mpc_sessions s USING(session_id) WHERE s.wallet_id=? OR s.key_ref=?
 UNION ALL SELECT 1 FROM mpc_sessions WHERE session_id=? UNION ALL SELECT 1 FROM mpc_opening_stops WHERE session_id=? OR next_id=?
 UNION ALL SELECT 1 FROM encrypted_secret_blobs WHERE instance_id=? AND wallet_id=? AND secret_type='mpc-config' AND deleted=0
 UNION ALL SELECT 1 FROM peer_records WHERE instance_id=? AND kind='TASK_CREATION' AND record_id=?)`, t.Task.Wallet.WalletID, t.Task.Wallet.KeyRef, r.NextID, r.NextID, r.NextID, host, t.Task.Wallet.WalletID, host, id).Scan(&used)
		if e != nil {
			return e
		}
		if used {
			return core.ErrWalletCreationUncertain
		}
		codec, _ := canonical.NewPeeringCodec()
		wire, _ := canonical.New()
		body, e := codec.EncodePeerCommand(q.Body)
		if e != nil {
			return e
		}
		proof, e := wire.EncodeSignedOwnerCommand(q.Proof)
		if e != nil {
			return e
		}
		_, e = tx.ExecContext(c, "INSERT INTO owner_task_renewals(instance_id,task_id,generation,body,proof) VALUES(?,?,?,?,?)", host, id, generation, body, proof)
		if e != nil {
			return insertError(e)
		}
		_, e = tx.ExecContext(c, "INSERT INTO owner_task_events(instance_id,task_id,phase) VALUES(?,?,?)", host, id, "AUTHORIZATION_RENEWED_"+string(q.Body.OperationID))
		return e
	})
}
