//go:build linux || darwin

package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/signing"
)

func readCommitment(ctx context.Context, tx *sql.Tx, ref core.WalletRef, request string) (out signing.SignatureCommitment, err error) {
	var session, scope, kind, logical string
	var plan, hash []byte
	e := tx.QueryRowContext(ctx, "SELECT session_id,plan_hash,signature_hash,secret_scope,secret_type,logical_key FROM main.mpc_signature_checkpoints WHERE instance_id=? AND wallet_id=? AND request_id=?", ref.InstanceID, ref.WalletID, request).Scan(&session, &plan, &hash, &scope, &kind, &logical)
	if errors.Is(e, sql.ErrNoRows) {
		return out, core.ErrNotFound
	}
	if e != nil {
		return out, e
	}
	if scope != "wallet" || kind != "raw-transaction" || len(plan) != 32 || len(hash) != 32 {
		return signing.SignatureCommitment{}, core.ErrStorageFailure
	}
	out = signing.SignatureCommitment{Wallet: ref, RequestID: request, SessionID: session, LogicalKey: logical}
	copy(out.PlanHash[:], plan)
	copy(out.SignatureHash[:], hash)
	if out.Validate() != nil {
		return signing.SignatureCommitment{}, core.ErrStorageFailure
	}
	return out, nil
}

func (r *mpcStore) Commitment(ctx context.Context, ref core.WalletRef, request string) (out signing.SignatureCommitment, err error) {
	err = r.scope.read(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if ref.Validate() != nil || !core.ValidToken(request, core.MaxIdentifierBytes) {
			return core.ErrInvalidArgument
		}
		var e error
		out, e = readCommitment(ctx, tx, ref, request)
		return e
	})
	if err != nil {
		return signing.SignatureCommitment{}, err
	}
	return out, nil
}

func (r *mpcStore) PutCommitment(ctx context.Context, c signing.SignatureCommitment) error {
	return r.putCommitment(ctx, c, false)
}
func (r *mpcStore) PutRecoveredCommitment(ctx context.Context, c signing.SignatureCommitment) error {
	return r.putCommitment(ctx, c, true)
}
func (r *mpcStore) putCommitment(ctx context.Context, c signing.SignatureCommitment, recovery bool) error {
	return r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if c.Validate() != nil || !m.ValidSessionID(c.SessionID) {
			return core.ErrInvalidArgument
		}
		host, e := requireInstance(ctx, tx, c.Wallet.InstanceID)
		if e != nil {
			return e
		}
		if host.NodeRole != core.RoleLocal {
			return core.ErrAuthorizationDenied
		}
		w, e := readWallet(ctx, tx, c.Wallet, host)
		if e != nil {
			return e
		}
		if w.Mode != core.WalletMPC2of2 {
			return core.ErrAuthorizationDenied
		}
		session, e := readMPC(ctx, tx, c.SessionID)
		if e != nil {
			return e
		}
		op := session.Record.Descriptor.Scope.Operation
		if w.State != core.WalletActive && !(w.State == core.WalletRecoveryLocked && op.AuthorizationKind == signing.AuthorizationOwnerRecovery) {
			return core.ErrAuthorizationDenied
		}
		if session.Record.Descriptor.Scope.SessionID != c.SessionID || session.Record.Descriptor.Scope.WalletID != c.Wallet.WalletID || op.Kind != m.Sign || op.RequestID != c.RequestID || [32]byte(op.PlanHash) != c.PlanHash {
			return core.ErrScopeMismatch
		}
		old, e := readCommitment(ctx, tx, c.Wallet, c.RequestID)
		if e == nil {
			if old == c {
				return nil
			}
			return core.ErrIdempotencyConflict
		}
		if !errors.Is(e, core.ErrNotFound) {
			return e
		}
		if session.Record.State != m.Running && !(recovery && session.Record.State == m.Unknown) {
			return core.ErrInvalidTransition
		}
		if _, e = tx.ExecContext(ctx, "INSERT INTO main.mpc_signature_checkpoints(instance_id,request_id,wallet_id,session_id,plan_hash,signature_hash,secret_scope,secret_type,logical_key) VALUES(?,?,?,?,?,?,?,?,?)", c.Wallet.InstanceID, c.RequestID, c.Wallet.WalletID, c.SessionID, c.PlanHash[:], c.SignatureHash[:], "wallet", "raw-transaction", c.LogicalKey); e != nil {
			return core.ErrStorageFailure
		}
		return nil
	})
}

// A completed delivery disposes the UNKNOWN key slot, not its quota. Keep
// the original session and failure evidence; the attempt can never run again.
func (r *mpcStore) ResolveDeliveredSign(ctx context.Context, ref core.WalletRef, request, sid string) error {
	return r.scope.use(ctx, func(c context.Context, tx *sql.Tx) error {
		sess, e := readMPC(c, tx, sid)
		if e != nil {
			return e
		}
		d := sess.Record.Descriptor
		if d.Scope.WalletID != ref.WalletID || d.Scope.Operation.Kind != m.Sign || d.Scope.Operation.RequestID != request {
			return core.ErrScopeMismatch
		}
		ack, e := readPeerRecord(c, tx, ref.InstanceID, peering.ResultReceived, request)
		if e != nil {
			return e
		}
		var a struct {
			Scope struct {
				Request, Session, Wallet string
				Plan                     identity.MessageDigest
			}
			Expected, BoxHash identity.MessageDigest
		}
		if ack.Body.State != "RECEIVED" || json.Unmarshal(ack.Body.Payload, &a) != nil || a.Scope.Request != request || a.Scope.Session != sid || a.Scope.Wallet != string(ref.WalletID) || a.Scope.Plan != d.Scope.Operation.PlanHash || a.Expected == (identity.MessageDigest{}) || a.BoxHash == (identity.MessageDigest{}) {
			return core.ErrScopeMismatch
		}
		switch ref.InstanceID {
		case d.Local.Device.Instance:
			cp, e := readCommitment(c, tx, ref, request)
			if e != nil {
				return e
			}
			if cp.SessionID != sid || cp.PlanHash != [32]byte(a.Scope.Plan) {
				return core.ErrScopeMismatch
			}
		case d.Policy.Device.Instance:
			b, e := readPeerRecord(c, tx, ref.InstanceID, peering.ResultDelivery, request)
			if e != nil {
				return e
			}
			var data struct{ Expected, BoxHash identity.MessageDigest }
			if b.Body.SourceHash != d.Scope.Operation.AuthorizationReceiptHash || json.Unmarshal(b.Body.Payload, &data) != nil || data.Expected != a.Expected || data.BoxHash != a.BoxHash {
				return core.ErrScopeMismatch
			}
		default:
			return core.ErrScopeMismatch
		}
		if _, e = tx.ExecContext(c, "INSERT INTO mpc_result_dispositions(session_id,instance_id,request_id,kind) VALUES(?,?,?,'SIGN_RESULT_RECEIVED') ON CONFLICT(session_id) DO NOTHING", sid, ref.InstanceID, request); e != nil {
			return e
		}
		rows, e := tx.ExecContext(c, "UPDATE mpc_sessions SET delivered_sign=session_id WHERE session_id=? AND instance_id=? AND state IN ('RUNNING','COMPLETED','UNKNOWN')", sid, ref.InstanceID)
		if e != nil {
			return e
		}
		return exactlyOne(rows)
	})
}
