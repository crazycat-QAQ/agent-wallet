//go:build linux || darwin

package sqlite

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	codec "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	signatures "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/identity"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"time"
)

func readConfirmation(ctx context.Context, tx *sql.Tx, ref model.JobRef) (evm.ConfirmationRecord, error) {
	return readConfirmationEvidence(ctx, tx, ref, nil)
}

// Publish the prepared and current rows only after every check on their
// relationship to the immutable confirmation has succeeded.
func readConfirmationEvidence(ctx context.Context, tx *sql.Tx, ref model.JobRef, evidence *storage.ConfirmedPlan) (out evm.ConfirmationRecord, err error) {
	var body, proof, job []byte
	var wallet string
	e := tx.QueryRowContext(ctx, "SELECT wallet_id,body,proof,confirmed_job,operation_id,event_id FROM main.transaction_confirmations WHERE instance_id=? AND request_id=?", ref.Wallet.InstanceID, ref.RequestID).Scan(&wallet, &body, &proof, &job, &out.Operation.OperationID, &out.Event.ID)
	if errors.Is(e, sql.ErrNoRows) {
		var events int
		if x := tx.QueryRowContext(ctx, "SELECT count(*) FROM main.transaction_confirmation_events WHERE instance_id=? AND request_id=?", ref.Wallet.InstanceID, ref.RequestID).Scan(&events); x != nil || events != 0 {
			return out, core.ErrStorageFailure
		}
		return out, core.ErrNotFound
	}
	if e != nil {
		return out, e
	}
	cc, e := codec.NewEVMConfirmationCodec()
	if e != nil {
		return out, e
	}
	pc, e := codec.New()
	if e != nil {
		return out, e
	}
	out.Request.Body, e = cc.DecodeConfirmation(body)
	if e != nil {
		return out, core.ErrStorageFailure
	}
	out.Request.Proof, e = pc.DecodeSignedAgentRequest(proof)
	if e != nil {
		return out, core.ErrStorageFailure
	}
	out.Job, e = strictJob(job)
	if e != nil {
		return out, e
	}
	out.Operation.Scope = core.OperationScope{InstanceID: ref.Wallet.InstanceID, WalletID: ref.Wallet.WalletID}
	var ew, er, kind, at string
	var sequence, version int64
	var planHash, proofHash []byte
	e = tx.QueryRowContext(ctx, "SELECT wallet_id,request_id,sequence,kind,plan_hash,proof_hash,job_version,created_at FROM main.transaction_confirmation_events WHERE instance_id=? AND event_id=?", ref.Wallet.InstanceID, out.Event.ID).Scan(&ew, &er, &sequence, &kind, &planHash, &proofHash, &version, &at)
	if e != nil || ew != wallet || er != ref.RequestID || sequence != 2 || kind != "AGENT_CONFIRMED" || len(planHash) != 32 || len(proofHash) != 32 || version != 3 {
		return out, core.ErrStorageFailure
	}
	out.Event.Ref = ref
	copy(out.Event.PlanHash[:], planHash)
	copy(out.Event.ProofHash[:], proofHash)
	out.Event.JobVersion = core.StateVersion(version)
	out.Event.CreatedAt, e = storedTime(at)
	if e != nil || wallet != string(ref.Wallet.WalletID) || out.Validate() != nil || out.Job.Ref != ref {
		return out, core.ErrStorageFailure
	}
	prepared, e := readPrepared(ctx, tx, ref)
	if e != nil {
		return out, e
	}
	if prepared.Job.ValidateUpdate(prepared.Job.Expected(), out.Job, model.Progress) != nil {
		return out, core.ErrStorageFailure
	}
	encoded, e := cc.EncodeConfirmation(evm.ConfirmBody{Ref: ref, Plan: prepared.Plan, NonceGeneration: prepared.NonceGeneration, JobVersion: prepared.Job.Version, ValidUntil: prepared.ValidUntil})
	if e != nil || !bytes.Equal(encoded, body) {
		return out, core.ErrStorageFailure
	}
	hash, e := cc.HashConfirmation(out.Request.Body)
	h := out.Request.Proof.Message.Header
	if e != nil || h.BodyHash != hash || authenticatedEnvelopeHash(identity.DomainAgentRequest, proof) != out.Job.ConfirmationProofHash {
		return out, core.ErrStorageFailure
	}
	phc, e := codec.NewEVMPlanCodec()
	if e != nil {
		return out, e
	}
	ph, e := phc.HashPlan(out.Request.Body.Plan)
	if e != nil || ph != out.Job.Plan.Hash {
		return out, core.ErrStorageFailure
	}
	key, e := confirmationAgent(ctx, tx, out.Job, false)
	if e != nil || key.Key.KeyID != out.Job.Agent.KeyID || key.BindingVersion != out.Job.Agent.BindingVersion {
		return out, core.ErrStorageFailure
	}
	sig, e := signatures.New(pc)
	if e != nil {
		return out, e
	}
	if sig.VerifyAgentRequest(ctx, key.Key.PublicKey, out.Request.Proof) != nil {
		return out, core.ErrStorageFailure
	}
	replay := out.Request.Proof.Message.Replay
	issued, expiry := time.UnixMilli(int64(replay.IssuedAt)), time.UnixMilli(int64(replay.Expiry))
	if out.Job.UpdatedAt.Before(issued.Add(-30*time.Second)) || out.Job.UpdatedAt.After(expiry) || !prepared.ValidUntil.IsZero() && !out.Job.UpdatedAt.Before(prepared.ValidUntil) {
		return out, core.ErrStorageFailure
	}
	current, e := readTransactionJob(ctx, tx, ref)
	if e != nil || current.Version < out.Job.Version || current.ConfirmationProofHash != out.Job.ConfirmationProofHash || current.UpdatedAt.Before(out.Job.UpdatedAt) {
		return out, core.ErrStorageFailure
	}
	op, e := readOperation(ctx, tx, out.Operation)
	expected, _ := json.Marshal(out.Receipt())
	if e != nil || op.Kind != core.OperationAuthenticatedRequest || op.State != core.OperationSucceeded || !bytes.Equal(expected, op.Result) {
		return out, core.ErrStorageFailure
	}
	rr, e := readReplay(ctx, tx, identity.ReplayRef{Subject: identity.ReplaySubject{InstanceID: ref.Wallet.InstanceID, WalletID: ref.Wallet.WalletID, Kind: identity.PrincipalAgent, PrincipalID: out.Job.Agent.Credential.AgentID, CredentialVersion: out.Job.Agent.Credential.CredentialVersion}, MessageID: replay.MessageID})
	signing, e2 := pc.HashAgentRequest(out.Request.Proof.Message)
	if e != nil || e2 != nil || rr.OperationID != out.Operation.OperationID || rr.ProofHash != identity.MessageDigest(out.Job.ConfirmationProofHash) || rr.SigningHash != signing || rr.Domain != identity.DomainAgentRequest || rr.RequestID != out.Request.Proof.Message.Request.RequestID || rr.Idempotency.Key != out.Request.Proof.Message.Request.IdempotencyKey || rr.Idempotency.Scope != out.Operation.Scope || rr.Proof.SessionID != replay.SessionID || rr.Proof.Sequence != replay.Sequence || rr.IssuedAt != replay.IssuedAt || rr.Expiry != replay.Expiry {
		return out, core.ErrStorageFailure
	}
	if evidence != nil {
		evidence.Current, evidence.Prepared = current, prepared
	}
	return out, nil
}
func (r *transactionRepository) GetConfirmation(ctx context.Context, ref model.JobRef) (evm.ConfirmationRecord, error) {
	v, err := r.ConfirmedPlan(ctx, ref)
	return v.Confirmation, err
}
func (r *transactionRepository) ConfirmedPlan(ctx context.Context, ref model.JobRef) (out storage.ConfirmedPlan, err error) {
	err = r.scope.read(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if ref.Validate() != nil {
			return core.ErrInvalidArgument
		}
		if _, e := requireInstance(ctx, tx, ref.Wallet.InstanceID); e != nil {
			return e
		}
		var e error
		out.Confirmation, e = readConfirmationEvidence(ctx, tx, ref, &out)
		return e
	})
	if err != nil {
		return storage.ConfirmedPlan{}, err
	}
	return out, nil
}
func (r *transactionRepository) Confirm(ctx context.Context, q evm.ConfirmRequest, op core.OperationRef, now time.Time, asyncMPC bool) (out evm.ConfirmationRecord, err error) {
	err = r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if q.Validate() != nil || op.Validate() != nil || !core.ValidTime(now) {
			return core.ErrInvalidArgument
		}
		cc, e := codec.NewEVMConfirmationCodec()
		if e != nil {
			return e
		}
		body, e := cc.EncodeConfirmation(q.Body)
		if e != nil {
			return e
		}
		hash, e := cc.HashConfirmation(q.Body)
		if e != nil {
			return e
		}
		h := q.Proof.Message.Header
		ref := q.Body.Ref
		if h.BodyType != evm.ConfirmBodyType || h.BodyHash != hash || h.Environment != ref.Environment || h.Resource != (identity.MessageResource{Kind: identity.ResourceWallet, InstanceID: ref.Wallet.InstanceID, WalletID: ref.Wallet.WalletID}) || op.Scope != (core.OperationScope{InstanceID: ref.Wallet.InstanceID, WalletID: ref.Wallet.WalletID}) {
			return core.ErrAuthenticationFailed
		}
		prepared, e := readPrepared(ctx, tx, ref)
		if e != nil {
			return e
		}
		expected, e := cc.EncodeConfirmation(evm.ConfirmBody{Ref: ref, Plan: prepared.Plan, NonceGeneration: prepared.NonceGeneration, JobVersion: prepared.Job.Version, ValidUntil: prepared.ValidUntil})
		if e != nil {
			return e
		}
		if !bytes.Equal(body, expected) {
			return core.ErrScopeMismatch
		}
		agent, e := confirmationAgent(ctx, tx, prepared.Job, true)
		if e != nil {
			return e
		}
		if agent.Status != identity.CredentialActive || q.Proof.Message.AgentID != prepared.Job.Agent.Credential.AgentID || identity.CredentialVersion(h.CredentialVersion) != prepared.Job.Agent.Credential.CredentialVersion || h.KeyID != prepared.Job.Agent.KeyID || agent.BindingVersion != prepared.Job.Agent.BindingVersion {
			return core.ErrScopeMismatch
		}
		pc, e := codec.New()
		if e != nil {
			return e
		}
		wire, e := pc.EncodeSignedAgentRequest(q.Proof)
		if e != nil {
			return e
		}
		proofHash := authenticatedEnvelopeHash(identity.DomainAgentRequest, wire)
		sig, e := signatures.New(pc)
		if e != nil {
			return e
		}
		if e = sig.VerifyAgentRequest(ctx, agent.Key.PublicKey, q.Proof); e != nil {
			return e
		}
		if e = sig.VerifyAgentRequest(ctx, agent.Key.PublicKey, prepared.Proof); e != nil {
			return core.ErrStorageFailure
		}
		var consumed int
		e = tx.QueryRowContext(ctx, "SELECT count(*) FROM main.replay_records WHERE instance_id=? AND wallet_id=? AND operation_id=? AND proof_hash=? AND principal_type='agent' AND principal_id=? AND credential_version=?", ref.Wallet.InstanceID, ref.Wallet.WalletID, op.OperationID, proofHash[:], q.Proof.Message.AgentID, int64(h.CredentialVersion)).Scan(&consumed)
		if e != nil || consumed != 1 {
			return core.ErrAuthenticationFailed
		}
		current, e := readTransactionJob(ctx, tx, ref)
		if e != nil {
			return e
		}
		if current.PlanState == model.PlanInvalidated || current.State == model.Cancelled || current.State == model.Expired {
			return core.ErrInvalidTransition
		}
		if (current.State == model.Prepared || current.State == model.AgentConfirmed) && !prepared.ValidUntil.IsZero() && !now.Before(prepared.ValidUntil) {
			return core.ErrInvalidTransition
		}
		lease, e := readNonceLease(ctx, tx, evm.NonceLeaseRef{Wallet: ref.Wallet, RequestID: ref.RequestID})
		if e != nil {
			return e
		}
		slot, e := readNonceSlot(ctx, tx, lease.Account, lease.Nonce)
		if e != nil {
			return e
		}
		if slot.State != evm.NonceReserved || slot.Lease != lease.Ref || slot.Generation != q.Body.NonceGeneration {
			return core.ErrVersionConflict
		}
		source, e := nonceOwner(ctx, tx, lease.Account, true)
		if e != nil {
			return e
		}
		if source.PlanBinding() != prepared.Job.Binding {
			return core.ErrScopeMismatch
		}
		previous, e := readConfirmation(ctx, tx, ref)
		if e == nil {
			out = previous
			return nil
		}
		if !errors.Is(e, core.ErrNotFound) {
			return e
		}
		if current.State != model.Prepared || current.Version != q.Body.JobVersion || current.PlanState != model.PlanPrepared {
			return core.ErrInvalidTransition
		}
		operation, e := readOperation(ctx, tx, op)
		if e != nil {
			return e
		}
		if operation.State != core.OperationRunning || operation.Kind != core.OperationAuthenticatedRequest {
			return core.ErrInvalidTransition
		}
		next := current
		next.State = model.AgentConfirmed
		next.PlanState = model.PlanConfirmed
		next.ConfirmationProofHash = proofHash
		next.Version++
		next.UpdatedAt = now
		if e = current.ValidateUpdate(current.Expected(), next, model.Progress); e != nil {
			return e
		}
		event := evm.ConfirmationEvent{ID: "confirmed-" + ref.RequestID, Ref: ref, PlanHash: next.Plan.Hash, ProofHash: proofHash, JobVersion: next.Version, CreatedAt: now}
		out = evm.ConfirmationRecord{Request: q, Job: next, Operation: op, Event: event}
		if e = out.Validate(); e != nil {
			return e
		}
		if asyncMPC && next.Binding.BackendID != wallet.MPCBackendID {
			return core.ErrScopeMismatch
		}
		raw, e := json.Marshal(next)
		if e != nil {
			return e
		}
		at := now.UTC().Format(businessTimeLayout)
		result, e := tx.ExecContext(ctx, "UPDATE main.transaction_jobs_v2 SET state=?,plan_state=?,version=?,updated_at=?,job=? WHERE instance_id=? AND request_id=? AND state=? AND plan_state=? AND version=?", next.State, next.PlanState, int64(next.Version), at, raw, ref.Wallet.InstanceID, ref.RequestID, current.State, current.PlanState, int64(current.Version))
		if e != nil || exactlyOne(result) != nil {
			return core.ErrStorageFailure
		}
		_, e = tx.ExecContext(ctx, "INSERT INTO main.transaction_confirmations(instance_id,request_id,wallet_id,body,proof,confirmed_job,operation_id,event_id) VALUES(?,?,?,?,?,?,?,?)", ref.Wallet.InstanceID, ref.RequestID, ref.Wallet.WalletID, body, wire, raw, op.OperationID, event.ID)
		if e != nil {
			return core.ErrStorageFailure
		}
		_, e = tx.ExecContext(ctx, "INSERT INTO main.transaction_confirmation_events(instance_id,event_id,wallet_id,request_id,sequence,kind,plan_hash,proof_hash,job_version,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)", ref.Wallet.InstanceID, event.ID, ref.Wallet.WalletID, ref.RequestID, 2, "AGENT_CONFIRMED", event.PlanHash[:], proofHash[:], int64(next.Version), at)
		if e != nil {
			return core.ErrStorageFailure
		}
		if asyncMPC {
			_, e = tx.ExecContext(ctx, "INSERT INTO main.async_mpc_confirmations(instance_id,request_id) VALUES(?,?)", ref.Wallet.InstanceID, ref.RequestID)
			return e
		}
		return nil
	})
	if err != nil {
		return evm.ConfirmationRecord{}, err
	}
	return out, nil
}
