//go:build darwin || linux

package sqlite

import (
	"bytes"
	"context"
	"database/sql"

	"encoding/json"

	cc "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	crypt "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	p "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

type refreshRepo struct{ scope *transactionScope }

func (t *transactionPorts) Refresh() storage.RefreshRepository { return &refreshRepo{t.scope} }
func (s *refreshRepo) Create(ctx context.Context, v storage.RefreshOperation) error {
	return s.scope.use(ctx, func(c context.Context, tx *sql.Tx) error {
		d := v.Descriptor
		b := v.Grant.Body
		if d.Validate() != nil || b.OperationID != core.OperationID(d.Scope.SessionID) || (b.Action != p.RefreshWallet && b.Action != p.ReplaceLocal) || d.Scope.Operation.RefreshSessionID != d.Scope.SessionID || b.WalletID != d.Scope.WalletID {
			return core.ErrScopeMismatch
		}
		host, e := sessionHost(c, tx, d)
		if e != nil {
			return e
		}
		pc, _ := cc.NewPeeringCodec()
		ic, _ := cc.New()
		command, e := pc.EncodePeerCommand(b)
		if e != nil {
			return e
		}
		proof, e := ic.EncodeSignedOwnerCommand(v.Grant.Proof)
		if e != nil {
			return e
		}
		_, e = tx.ExecContext(c, "INSERT INTO refresh_operations(session_id,instance_id,wallet_id,creation_id,command,proof) VALUES(?,?,?,?,?,?)", d.Scope.SessionID, host, b.WalletID, v.Creation, command, proof)
		return insertError(e)
	})
}
func readRefresh(c context.Context, tx *sql.Tx, id string) (v storage.RefreshOperation, e error) {
	return readRefreshOperation(c, tx, id, nil)
}

// existing, when supplied, was checked by readMPCRow for id in this transaction.
func readRefreshOperation(c context.Context, tx *sql.Tx, id string, existing *m.Record) (v storage.RefreshOperation, e error) {
	// Activation, wallet binding and round authorization can all reference
	// the very same six signed statements within one SQLite snapshot.
	reads := peerReads(c)
	if reads != nil && reads.refresh != nil && reads.refresh.Descriptor.Scope.SessionID == id {
		v = *reads.refresh
		if existing != nil && existing.Descriptor != v.Descriptor {
			return storage.RefreshOperation{}, core.ErrScopeMismatch
		}
		v.Grant.Body = v.Grant.Body.Clone()
		return v, nil
	}
	var cmd, proof []byte
	e = tx.QueryRowContext(c, "SELECT creation_id,command,proof FROM refresh_operations WHERE session_id=?", id).Scan(&v.Creation, &cmd, &proof)
	if e != nil {
		return v, rowError(e)
	}
	if existing == nil {
		row, err := readMPCRow(c, tx, id)
		if err != nil {
			return v, err
		}
		existing = &row.Record
	} else if existing.Descriptor.Scope.SessionID != id {
		return v, core.ErrScopeMismatch
	}
	v.Descriptor = existing.Descriptor
	pc, _ := cc.NewPeeringCodec()
	ic, _ := cc.New()
	v.Grant.Body, e = pc.DecodePeerCommand(cmd)
	if e != nil {
		return v, e
	}
	v.Grant.Proof, e = ic.DecodeSignedOwnerCommand(proof)
	if e != nil {
		return v, e
	}
	hash, e := pc.HashPeerCommand(v.Grant.Body)
	if e != nil || hash != v.Grant.Proof.Message.Header.BodyHash || hash != v.Descriptor.Scope.Operation.OwnerCommandHash {
		return v, core.ErrStorageFailure
	}
	// The original historical Owner key authenticates the stored grant even
	// after credential rotation. New transitions separately require the current Owner.
	host, e := sessionHost(c, tx, v.Descriptor)
	if e != nil {
		return v, e
	}
	owner, e := getOwner(c, tx, identity.OwnerCredentialRef{InstanceID: host, CredentialVersion: identity.CredentialVersion(v.Grant.Proof.Message.Header.CredentialVersion)})
	if e != nil {
		return v, e
	}
	signatures, _ := crypt.New(ic)
	if e = signatures.VerifyOwnerCommand(c, owner.Key.PublicKey, v.Grant.Proof); e != nil {
		return v, e
	}
	rows, e := tx.QueryContext(c, "SELECT step,statement FROM refresh_statements WHERE session_id=? ORDER BY step", id)
	if e != nil {
		return v, e
	}
	defer rows.Close()
	for rows.Next() {
		var i int
		var raw []byte
		if e = rows.Scan(&i, &raw); e != nil {
			return v, e
		}
		var st m.RefreshStatement
		if json.Unmarshal(raw, &st) != nil || st.Step != i {
			return v, core.ErrStorageFailure
		}
		if e = checkStatement(*existing, v.Statements, st); e != nil {
			return v, e
		}
		v.Statements[i-1] = st
	}
	if err := rows.Err(); err != nil {
		return storage.RefreshOperation{}, err
	}
	if reads != nil {
		saved := v
		saved.Grant.Body = saved.Grant.Body.Clone()
		reads.refresh = &saved
	}
	return v, nil
}
func checkStatement(r m.Record, old [6]m.RefreshStatement, st m.RefreshStatement) error {
	msg, e := st.Message(r)
	if e != nil || msg != st.Proof.Message {
		return core.ErrScopeMismatch
	}
	sender := r.Descriptor.Local
	if st.Step%2 == 0 {
		sender = r.Descriptor.Policy
	}
	ic, _ := cc.New()
	sig, _ := crypt.New(ic)
	if e = sig.VerifyPeerEnvelope(context.Background(), sender.Device.Key.PublicKey, st.Proof); e != nil {
		return e
	}
	var prior, other [32]byte
	if st.Step > 2 {
		last := old[st.Step-2]
		if last.Step != st.Step-1 || old[0].Step != 1 || old[1].Step != 2 {
			return core.ErrInvalidTransition
		}
		prior = last.Digest()
		other = old[0].Digest()
		base := old[(st.Step+1)%2]
		if base.Placement != st.Placement || base.Config != st.Config || base.Package != st.Package || base.Envelope != st.Envelope || base.Root != st.Root || base.Chain != st.Chain {
			return core.ErrScopeMismatch
		}
	}
	for _, v := range old[:2] {
		if v.Step != 0 && (v.Root != st.Root || v.Config != st.Config || v.Chain != st.Chain) {
			return core.ErrScopeMismatch
		}
	}
	if st.Prior != prior || st.Other != other {
		return core.ErrScopeMismatch
	}
	return nil
}
func (s *refreshRepo) Get(ctx context.Context, id string) (v storage.RefreshOperation, e error) {
	e = s.scope.read(ctx, func(c context.Context, tx *sql.Tx) error { var e error; v, e = readRefresh(c, tx, id); return e })
	return
}
func (s *refreshRepo) Locked(ctx context.Context, r core.WalletRef) (locked bool, e error) {
	e = s.scope.read(ctx, func(c context.Context, tx *sql.Tx) error {
		return tx.QueryRowContext(c, "SELECT EXISTS(SELECT 1 FROM refresh_operations WHERE instance_id=? AND wallet_id=? AND finished=0)", r.InstanceID, r.WalletID).Scan(&locked)
	})
	return
}
func (s *refreshRepo) Pending(ctx context.Context, after string, limit int) (out []string, e error) {
	if limit < 1 || limit > 100 {
		return nil, core.ErrInvalidArgument
	}
	e = s.scope.use(ctx, func(c context.Context, tx *sql.Tx) error {
		rows, e := tx.QueryContext(c, "SELECT session_id FROM refresh_operations WHERE finished=0 AND session_id>? ORDER BY session_id LIMIT ?", after, limit)
		if e != nil {
			return e
		}
		defer rows.Close()
		for rows.Next() {
			var id string
			if e := rows.Scan(&id); e != nil {
				return e
			}
			out = append(out, id)
		}
		return rows.Err()
	})
	return
}
func (s *refreshRepo) SavePacket(ctx context.Context, id string, p wallet.ConfigBackup) error {
	return s.scope.use(ctx, func(c context.Context, tx *sql.Tx) error {
		if p.Size() == 0 {
			return core.ErrInvalidArgument
		}
		r, e := tx.ExecContext(c, "UPDATE refresh_operations SET packet=COALESCE(packet,?) WHERE session_id=? AND (packet IS NULL OR packet=?)", p.Bytes(), id, p.Bytes())
		if e != nil {
			return e
		}
		return exactlyOne(r)
	})
}
func (s *refreshRepo) Packet(ctx context.Context, id string) (v wallet.ConfigBackup, e error) {
	e = s.scope.use(ctx, func(c context.Context, tx *sql.Tx) error {
		var raw []byte
		e := tx.QueryRowContext(c, "SELECT packet FROM refresh_operations WHERE session_id=? AND packet IS NOT NULL", id).Scan(&raw)
		if e != nil {
			return rowError(e)
		}
		v, e = wallet.NewConfigBackup(raw)
		return e
	})
	return
}
func (s *refreshRepo) Append(ctx context.Context, id string, st m.RefreshStatement) error {
	return s.scope.use(ctx, func(c context.Context, tx *sql.Tx) error {
		v, e := readRefresh(c, tx, id)
		if e != nil {
			return e
		}
		r, e := readMPCRow(c, tx, id)
		if e != nil {
			return e
		}
		if r.Record.State != m.Completed && r.Record.State != m.Unknown {
			return core.ErrInvalidTransition
		}
		if e = checkStatement(r.Record, v.Statements, st); e != nil {
			return e
		}
		old := v.Statements[st.Step-1]
		if old.Step != 0 {
			if old != st {
				return core.ErrIdempotencyConflict
			}
			return nil
		}
		var cfg, root, chain []byte
		e = tx.QueryRowContext(c, "SELECT config_id,root_public,chain_hash FROM mpc_refresh_candidates WHERE session_id=? UNION ALL SELECT config_id,root_public,chain_hash FROM replacement_candidates WHERE session_id=?", id, id).Scan(&cfg, &root, &chain)
		if e != nil {
			return rowError(e)
		}
		if !bytes.Equal(cfg, st.Config[:]) || !bytes.Equal(root, st.Root[:]) || !bytes.Equal(chain, st.Chain[:]) {
			return core.ErrScopeMismatch
		}
		raw, e := json.Marshal(st)
		if e != nil {
			return e
		}
		return mpcAtomic(c, tx, func() error {
			_, e = tx.ExecContext(c, "INSERT INTO refresh_statements VALUES(?,?,?)", id, st.Step, raw)
			if e != nil {
				return insertError(e)
			}
			return applyRefresh(c, tx, v, st)
		})
	})
}
