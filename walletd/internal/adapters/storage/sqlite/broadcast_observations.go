//go:build linux || darwin

package sqlite

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	crypt "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/identity"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/signing"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	"time"
)

type observationRepository struct{ scope *transactionScope }

func reportHead(ctx context.Context, tx *sql.Tx, ref job.JobRef) (uint64, error) {
	host, e := requireInstance(ctx, tx, ref.Wallet.InstanceID)
	if e != nil {
		return 0, e
	}
	w, e := readWallet(ctx, tx, ref.Wallet, host)
	if e != nil {
		return 0, e
	}
	if ref.Validate() != nil || host.State != core.InstanceInitialized || host.Environment != ref.Environment || !(host.NodeRole == core.RoleLocal && (w.Mode == core.WalletMPC2of2 || w.Mode == core.WalletLocalHD) || host.NodeRole == core.RolePolicy && w.Mode == core.WalletMPC2of2) {
		return 0, core.ErrScopeMismatch
	}
	var seq, count, max int64
	var wallet string
	e = tx.QueryRowContext(ctx, "SELECT wallet_id,sequence FROM main.broadcast_report_heads_v2 WHERE instance_id=? AND request_id=?", ref.Wallet.InstanceID, ref.RequestID).Scan(&wallet, &seq)
	missing := errors.Is(e, sql.ErrNoRows)
	if e != nil && !missing {
		return 0, e
	}
	if e = tx.QueryRowContext(ctx, "SELECT count(*),coalesce(max(sequence),0) FROM main.broadcast_observations_v2 WHERE instance_id=? AND request_id=?", ref.Wallet.InstanceID, ref.RequestID).Scan(&count, &max); e != nil {
		return 0, e
	}
	if missing {
		if count != 0 {
			return 0, core.ErrStorageFailure
		}
		return 0, nil
	}
	if wallet != string(ref.Wallet.WalletID) || seq < 1 || seq > 1024 || seq != count || seq != max {
		return 0, core.ErrStorageFailure
	}
	return uint64(seq), nil
}
func readReport(ctx context.Context, tx *sql.Tx, ref job.JobRef, id string) (out evm.BroadcastObservation, err error) {
	if ref.Validate() != nil || !core.ValidToken(id, core.MaxIdentifierBytes) {
		return out, core.ErrInvalidArgument
	}
	var raw, proof, bh, ph []byte
	var wallet, at string
	var seq int64
	e := tx.QueryRowContext(ctx, "SELECT wallet_id,sequence,body,proof,body_hash,proof_hash,operation_id,created_at FROM main.broadcast_observations_v2 WHERE instance_id=? AND request_id=? AND report_id=?", ref.Wallet.InstanceID, ref.RequestID, id).Scan(&wallet, &seq, &raw, &proof, &bh, &ph, &out.Receipt.Operation.OperationID, &at)
	if e != nil {
		return out, rowError(e)
	}
	bc, _ := canonical.NewBroadcastReportCodec()
	pc, _ := canonical.New()
	out.Request.Body, e = bc.DecodeBroadcastReport(raw)
	if e != nil {
		return evm.BroadcastObservation{}, core.ErrStorageFailure
	}
	out.Request.Proof, e = pc.DecodeSignedAgentRequest(proof)
	if e != nil {
		return evm.BroadcastObservation{}, core.ErrStorageFailure
	}
	out.Receipt.Ref = ref
	out.Receipt.ReportID = id
	out.Receipt.Sequence = uint64(seq)
	out.Receipt.Operation.Scope = core.OperationScope{InstanceID: ref.Wallet.InstanceID, WalletID: ref.Wallet.WalletID}
	out.Receipt.CreatedAt, e = storedTime(at)
	if e != nil || wallet != string(ref.Wallet.WalletID) || seq < 1 || len(bh) != 32 || len(ph) != 32 {
		return evm.BroadcastObservation{}, core.ErrStorageFailure
	}
	copy(out.Receipt.BodyHash[:], bh)
	copy(out.Receipt.ProofHash[:], ph)
	if out.Validate() != nil {
		return evm.BroadcastObservation{}, core.ErrStorageFailure
	}
	hash, e := bc.HashBroadcastReport(out.Request.Body)
	if e != nil || hash != out.Receipt.BodyHash || authenticatedEnvelopeHash(identity.DomainAgentRequest, proof) != out.Receipt.ProofHash {
		return evm.BroadcastObservation{}, core.ErrStorageFailure
	}
	if e = verifyReportProof(ctx, tx, out.Request, out.Receipt.Operation, hash, proof, false); e != nil {
		return evm.BroadcastObservation{}, e
	}
	op, e := readOperation(ctx, tx, out.Receipt.Operation)
	result, _ := json.Marshal(out.Receipt)
	if e != nil || op.State != core.OperationSucceeded || op.Kind != core.OperationAuthenticatedRequest || !bytes.Equal(result, op.Result) {
		return evm.BroadcastObservation{}, core.ErrStorageFailure
	}
	issued := time.UnixMilli(int64(out.Request.Proof.Message.Replay.IssuedAt))
	expiry := time.UnixMilli(int64(out.Request.Proof.Message.Replay.Expiry))
	if out.Receipt.CreatedAt.Before(issued.Add(-30*time.Second)) || out.Receipt.CreatedAt.After(expiry) {
		return evm.BroadcastObservation{}, core.ErrStorageFailure
	}
	return out, nil
}
func verifyReportProof(ctx context.Context, tx *sql.Tx, q evm.BroadcastRequest, op core.OperationRef, hash [32]byte, wire []byte, active bool) error {
	b, p := q.Body, q.Proof
	h := p.Message.Header
	if h.BodyType != evm.BroadcastReportBodyType || h.BodyHash != identity.MessageDigest(hash) || h.Domain != identity.DomainAgentRequest || h.Environment != b.Ref.Environment || h.Resource != (identity.MessageResource{Kind: identity.ResourceWallet, InstanceID: b.Ref.Wallet.InstanceID, WalletID: b.Ref.Wallet.WalletID}) || op.Scope != (core.OperationScope{InstanceID: b.Ref.Wallet.InstanceID, WalletID: b.Ref.Wallet.WalletID}) {
		return core.ErrAuthenticationFailed
	}
	var binding job.AgentBinding
	var agent identity.AgentCredential
	j, je := readTransactionJob(ctx, tx, b.Ref)
	if je == nil && j.Binding.BackendID == wallet.MPCBackendID {
		cp, e := readCommitment(ctx, tx, b.Ref.Wallet, b.Ref.RequestID)
		if e != nil {
			return e
		}
		prep, e := readPrepared(ctx, tx, b.Ref)
		if e != nil {
			return e
		}
		if j.State != job.Signed || b.SigningAttemptID != j.Attempt.ID || b.PlanHash != j.Plan.Hash || b.Generation != prep.NonceGeneration || cp.SignatureHash != j.Result.Hash || cp.PlanHash != [32]byte(b.PlanHash) {
			return core.ErrScopeMismatch
		}
		binding = j.Agent
		agent, e = confirmationAgent(ctx, tx, j, active)
		if e != nil {
			return e
		}
	} else {
		g, e := readGateRecord(ctx, tx, b.Ref)
		if e == nil {
			if g.Exposure.Receipt.Request.PlanHash != b.PlanHash || g.Exposure.Receipt.Reservation.Slot.Generation != b.Generation || g.Exposure.Receipt.Request.SigningAttemptID != b.SigningAttemptID {
				return core.ErrScopeMismatch
			}
			j, x := readTransactionJob(ctx, tx, b.Ref)
			if x != nil {
				return x
			}
			binding = j.Agent
		} else if errors.Is(e, core.ErrNotFound) {
			r, x := readReplacement(ctx, tx, b.Ref)
			if x != nil {
				return x
			}
			if r.Request.Proof.Agent == nil {
				return core.ErrScopeMismatch
			}
			attempt := signing.MPCAttemptID(b.Ref.RequestID)
			if r.Plan.Header().Binding.BackendID == wallet.MPCBackendID {
				cp, e := readCommitment(ctx, tx, b.Ref.Wallet, b.Ref.RequestID)
				if e != nil || cp.PlanHash != r.PlanHash {
					return core.ErrScopeMismatch
				}
			} else {
				certificate, x := readReplacementCertificate(ctx, tx, b.Ref, "EXPOSURE")
				if x != nil {
					return x
				}
				attempt = certificate.Body.AttemptID
			}
			if r.PlanHash != b.PlanHash || r.Slot.Generation != b.Generation || attempt != b.SigningAttemptID {
				return core.ErrScopeMismatch
			}
			actor, x := replacementAgent(ctx, tx, identity.AgentCredentialRef{Wallet: b.Ref.Wallet, AgentID: r.Request.Proof.Agent.Message.AgentID, CredentialVersion: identity.CredentialVersion(r.Request.Proof.Header().CredentialVersion)}, active)
			if x != nil {
				return x
			}
			binding = job.AgentBinding{Credential: actor.Ref, BindingVersion: actor.BindingVersion, KeyID: actor.Key.KeyID}
		} else {
			return e
		}
		agent, e = replacementAgent(ctx, tx, binding.Credential, active)
		if e != nil {
			return e
		}
	}
	if p.Message.AgentID != binding.Credential.AgentID || h.KeyID != binding.KeyID || h.CredentialVersion != core.StateVersion(binding.Credential.CredentialVersion) {
		return core.ErrScopeMismatch
	}
	if active && agent.Status != identity.CredentialActive {
		return core.ErrAuthenticationFailed
	}
	pc, _ := canonical.New()
	sig, _ := crypt.New(pc)
	if e := sig.VerifyAgentRequest(ctx, agent.Key.PublicKey, p); e != nil {
		return e
	}
	rr, e := readReplay(ctx, tx, identity.ReplayRef{Subject: identity.ReplaySubject{InstanceID: b.Ref.Wallet.InstanceID, WalletID: b.Ref.Wallet.WalletID, Kind: identity.PrincipalAgent, PrincipalID: p.Message.AgentID, CredentialVersion: binding.Credential.CredentialVersion}, MessageID: p.Message.Replay.MessageID})
	signing, x := pc.HashAgentRequest(p.Message)
	if e != nil || x != nil || rr.OperationID != op.OperationID || rr.ProofHash != identity.MessageDigest(authenticatedEnvelopeHash(identity.DomainAgentRequest, wire)) || rr.SigningHash != signing || rr.Domain != identity.DomainAgentRequest || rr.Proof.SessionID != p.Message.Replay.SessionID || rr.Proof.Sequence != p.Message.Replay.Sequence || rr.Idempotency.Key != p.Message.Request.IdempotencyKey || rr.RequestID != p.Message.Request.RequestID {
		return core.ErrAuthenticationFailed
	}
	return nil
}
func (r *observationRepository) Report(ctx context.Context, q evm.BroadcastRequest, op core.OperationRef, now time.Time) (out evm.BroadcastObservation, err error) {
	err = r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if q.Validate() != nil || op.Validate() != nil || !core.ValidTime(now) {
			return core.ErrInvalidArgument
		}
		head, e := reportHead(ctx, tx, q.Body.Ref)
		if e != nil {
			return e
		}
		bc, _ := canonical.NewBroadcastReportCodec()
		pc, _ := canonical.New()
		raw, e := bc.EncodeBroadcastReport(q.Body)
		if e != nil {
			return e
		}
		hash, e := bc.HashBroadcastReport(q.Body)
		if e != nil {
			return e
		}
		wire, e := pc.EncodeSignedAgentRequest(q.Proof)
		if e != nil {
			return e
		}
		if e = verifyReportProof(ctx, tx, q, op, hash, wire, true); e != nil {
			return e
		}
		old, e := readReport(ctx, tx, q.Body.Ref, q.Body.ReportID)
		if e == nil {
			b, _ := bc.EncodeBroadcastReport(old.Request.Body)
			if !bytes.Equal(b, raw) {
				return core.ErrIdempotencyConflict
			}
			out = old
			return nil
		}
		if !errors.Is(e, core.ErrNotFound) {
			return e
		}
		if head >= 1024 {
			return core.ErrInvalidTransition
		}
		operation, e := readOperation(ctx, tx, op)
		if e != nil || operation.State != core.OperationRunning || operation.Kind != core.OperationAuthenticatedRequest {
			return core.ErrInvalidTransition
		}
		if now.Before(time.UnixMilli(int64(q.Proof.Message.Replay.IssuedAt)).Add(-30*time.Second)) || now.After(time.UnixMilli(int64(q.Proof.Message.Replay.Expiry))) {
			return core.ErrAuthenticationExpired
		}
		out = evm.BroadcastObservation{Request: q, Receipt: evm.BroadcastReceipt{Ref: q.Body.Ref, ReportID: q.Body.ReportID, Sequence: head + 1, BodyHash: hash, ProofHash: authenticatedEnvelopeHash(identity.DomainAgentRequest, wire), Operation: op, CreatedAt: now}}
		if head == 0 {
			_, e = tx.ExecContext(ctx, "INSERT INTO main.broadcast_report_heads_v2(instance_id,request_id,wallet_id,sequence) VALUES(?,?,?,1)", q.Body.Ref.Wallet.InstanceID, q.Body.Ref.RequestID, q.Body.Ref.Wallet.WalletID)
		} else {
			var result sql.Result
			result, e = tx.ExecContext(ctx, "UPDATE main.broadcast_report_heads_v2 SET sequence=sequence+1 WHERE instance_id=? AND request_id=? AND sequence=?", q.Body.Ref.Wallet.InstanceID, q.Body.Ref.RequestID, head)
			if e == nil {
				e = exactlyOne(result)
			}
		}
		if e != nil {
			return core.ErrStorageFailure
		}
		_, e = tx.ExecContext(ctx, "INSERT INTO main.broadcast_observations_v2(instance_id,request_id,report_id,wallet_id,sequence,body,proof,body_hash,proof_hash,operation_id,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)", q.Body.Ref.Wallet.InstanceID, q.Body.Ref.RequestID, q.Body.ReportID, q.Body.Ref.Wallet.WalletID, head+1, raw, wire, hash[:], out.Receipt.ProofHash[:], op.OperationID, now.UTC().Format(businessTimeLayout))
		if e != nil {
			return core.ErrStorageFailure
		}
		return nil
	})
	if err != nil {
		return evm.BroadcastObservation{}, err
	}
	return
}
func (r *observationRepository) GetReport(ctx context.Context, ref job.JobRef, id string) (out evm.BroadcastObservation, err error) {
	err = r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if _, e := reportHead(ctx, tx, ref); e != nil {
			return e
		}
		var e error
		out, e = readReport(ctx, tx, ref, id)
		return e
	})
	if err != nil {
		return evm.BroadcastObservation{}, err
	}
	return
}
func (r *observationRepository) Reports(ctx context.Context, ref job.JobRef, after uint64, limit int) (out []evm.BroadcastObservation, err error) {
	err = r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if limit < 1 || limit > 100 || after > 1024 {
			return core.ErrInvalidArgument
		}
		if _, e := reportHead(ctx, tx, ref); e != nil {
			return e
		}
		rows, e := tx.QueryContext(ctx, "SELECT report_id FROM main.broadcast_observations_v2 WHERE instance_id=? AND request_id=? AND sequence>? ORDER BY sequence LIMIT ?", ref.Wallet.InstanceID, ref.RequestID, after, limit)
		if e != nil {
			return e
		}
		var ids []string
		for rows.Next() {
			var id string
			if e = rows.Scan(&id); e != nil {
				_ = rows.Close()
				return e
			}
			ids = append(ids, id)
		}
		e = rows.Err()
		_ = rows.Close()
		if e != nil {
			return e
		}
		for i, id := range ids {
			v, e := readReport(ctx, tx, ref, id)
			if e != nil {
				return e
			}
			if v.Receipt.Sequence != after+uint64(i)+1 {
				return core.ErrStorageFailure
			}
			out = append(out, v)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return
}

func (r *observationRepository) LatestReport(ctx context.Context, ref job.JobRef) (out evm.BroadcastObservation, err error) {
	err = r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		head, e := reportHead(ctx, tx, ref)
		if e != nil {
			return e
		}
		if head == 0 {
			return core.ErrNotFound
		}
		var id string
		e = tx.QueryRowContext(ctx, "SELECT report_id FROM main.broadcast_observations_v2 WHERE instance_id=? AND request_id=? AND sequence=?", ref.Wallet.InstanceID, ref.RequestID, head).Scan(&id)
		if e != nil {
			return rowError(e)
		}
		out, e = readReport(ctx, tx, ref, id)
		return e
	})
	if err != nil {
		return evm.BroadcastObservation{}, err
	}
	return out, nil
}
