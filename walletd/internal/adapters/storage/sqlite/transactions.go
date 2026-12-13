//go:build linux || darwin

package sqlite

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	codec "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	txmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	ports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"io"
	"time"
)

type transactionRepository struct{ scope *transactionScope }

var _ ports.TransactionRepository = (*transactionRepository)(nil)

const preparedColumns = "instance_id,request_id,wallet_id,environment,plan_version,plan_hash,intent_hash,agent_id,credential_version,binding_version,idempotency_key,client_request_id,operation_id,initial_job,intent,plan,proof,event_id,prepared_at,nonce_generation"

func strictJob(raw []byte) (out txmodel.Job, err error) {
	if len(raw) == 0 || len(raw) > 16384 {
		return out, core.ErrStorageFailure
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&out) != nil || d.Decode(new(any)) != io.EOF || out.Validate() != nil {
		return txmodel.Job{}, core.ErrStorageFailure
	}
	canonical, e := json.Marshal(out)
	if e != nil || !bytes.Equal(raw, canonical) {
		return txmodel.Job{}, core.ErrStorageFailure
	}
	return out, nil
}

const transactionJobColumns = "request_id,wallet_id,environment,state,plan_state,version,created_at,updated_at,job"

func readTransactionJob(ctx context.Context, tx *sql.Tx, ref txmodel.JobRef) (txmodel.Job, error) {
	if e := checkTransactionTables(ctx, tx); e != nil {
		return txmodel.Job{}, e
	}
	row := tx.QueryRowContext(ctx, "SELECT "+transactionJobColumns+" FROM main.transaction_jobs_v2 WHERE instance_id=? AND request_id=?", ref.Wallet.InstanceID, ref.RequestID)
	j, e := scanTransactionJob(row, ref.Wallet, ref.Environment)
	if e == nil && j.Ref != ref {
		return txmodel.Job{}, core.ErrScopeMismatch
	}
	return j, e
}

func scanTransactionJob(row rowScanner, scope core.WalletRef, environment string) (txmodel.Job, error) {
	ref := txmodel.JobRef{Wallet: scope, Environment: environment}
	var wallet, env, state, planState, created, updated string
	var version int64
	var raw []byte
	if e := row.Scan(&ref.RequestID, &wallet, &env, &state, &planState, &version, &created, &updated, &raw); e != nil {
		return txmodel.Job{}, rowError(e)
	}
	j, e := strictJob(raw)
	if e != nil {
		return txmodel.Job{}, e
	}
	if j.Ref != ref {
		return txmodel.Job{}, core.ErrScopeMismatch
	}
	if wallet != string(j.Ref.Wallet.WalletID) || env != j.Ref.Environment || state != string(j.State) || planState != string(j.PlanState) || version != int64(j.Version) || created != j.CreatedAt.UTC().Format(businessTimeLayout) || updated != j.UpdatedAt.UTC().Format(businessTimeLayout) {
		return txmodel.Job{}, core.ErrStorageFailure
	}
	return j, nil
}
func immutableJob(a, b txmodel.Job) bool {
	return a.Ref == b.Ref && a.Binding == b.Binding && a.Agent == b.Agent && a.IntentHash == b.IntentHash && a.Plan == b.Plan && a.CreatedAt.Equal(b.CreatedAt)
}
func readPrepared(ctx context.Context, tx *sql.Tx, ref txmodel.JobRef) (r evm.PreparedRecord, err error) {
	bad := func() (evm.PreparedRecord, error) { return evm.PreparedRecord{}, core.ErrStorageFailure }
	if e := checkTransactionTables(ctx, tx); e != nil {
		return evm.PreparedRecord{}, e
	}
	var generation int64
	var instance core.InstanceID
	var request, wallet, env, agent, idem, client, eventID, at string
	var planVersion, credential, binding int64
	var planHash, intentHash, jobRaw, intentRaw, planRaw, proofRaw []byte
	err = tx.QueryRowContext(ctx, "SELECT "+preparedColumns+" FROM main.transaction_plans_v2 WHERE instance_id=? AND request_id=?", ref.Wallet.InstanceID, ref.RequestID).Scan(&instance, &request, &wallet, &env, &planVersion, &planHash, &intentHash, &agent, &credential, &binding, &idem, &client, &r.Operation.OperationID, &jobRaw, &intentRaw, &planRaw, &proofRaw, &eventID, &at, &generation)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			var count int64
			e := tx.QueryRowContext(ctx, "SELECT (SELECT count(*) FROM main.transaction_jobs_v2 WHERE instance_id=? AND request_id=?)+(SELECT count(*) FROM main.transaction_events_v2 WHERE instance_id=? AND request_id=?)", ref.Wallet.InstanceID, ref.RequestID, ref.Wallet.InstanceID, ref.RequestID).Scan(&count)
			if e != nil || count != 0 {
				return bad()
			}
		}
		return evm.PreparedRecord{}, rowError(err)
	}
	r.NonceGeneration = core.StateVersion(generation)
	r.Job, err = strictJob(jobRaw)
	if err != nil {
		return bad()
	}
	if r.Job.Ref != ref {
		return evm.PreparedRecord{}, core.ErrScopeMismatch
	}
	ic, e := codec.NewEVMIntentCodec()
	if e != nil {
		return bad()
	}
	pc, e := codec.NewEVMPlanCodec()
	if e != nil {
		return bad()
	}
	proofCodec, e := codec.New()
	if e != nil {
		return bad()
	}
	r.Intent, e = ic.DecodeIntent(intentRaw)
	if e != nil {
		return bad()
	}
	r.Plan, e = pc.DecodePlan(planRaw)
	if e != nil {
		return bad()
	}
	r.Proof, e = proofCodec.DecodeSignedAgentRequest(proofRaw)
	if e != nil {
		return bad()
	}
	ih, e := ic.HashIntent(r.Intent)
	if e != nil {
		return bad()
	}
	ph, e := pc.HashPlan(r.Plan)
	if e != nil {
		return bad()
	}
	j := r.Job
	r.Operation.Scope = core.OperationScope{InstanceID: j.Ref.Wallet.InstanceID, WalletID: j.Ref.Wallet.WalletID}
	if len(planHash) != 32 || len(intentHash) != 32 || j.Ref.Wallet.InstanceID != instance || j.Ref.RequestID != request || string(j.Ref.Wallet.WalletID) != wallet || j.Ref.Environment != env || j.Agent.Credential.AgentID != agent || int64(j.Agent.Credential.CredentialVersion) != credential || int64(j.Agent.BindingVersion) != binding || int64(j.Plan.SchemaVersion) != planVersion || !bytes.Equal(planHash, ph[:]) || !bytes.Equal(intentHash, ih[:]) || j.Plan.Hash != ph || j.IntentHash != [32]byte(ih) || j.UpdatedAt.UTC().Format(businessTimeLayout) != at || r.Proof.Message.Request.RequestID != client || r.Proof.Message.Request.IdempotencyKey != idem {
		return bad()
	}
	var ew, er, kind, created string
	var seq, ver int64
	var eh []byte
	e = tx.QueryRowContext(ctx, "SELECT wallet_id,request_id,sequence,kind,plan_hash,job_version,created_at FROM main.transaction_events_v2 WHERE instance_id=? AND event_id=?", instance, eventID).Scan(&ew, &er, &seq, &kind, &eh, &ver, &created)
	if e != nil {
		return bad()
	}
	if seq != 1 || ver != 2 || len(eh) != 32 || ew != wallet || er != request {
		return bad()
	}
	when, e := storedTime(created)
	if e != nil {
		return bad()
	}
	r.Event = txmodel.PreparedEvent{ID: eventID, Ref: ref, Sequence: uint64(seq), Kind: kind, PlanHash: [32]byte(eh), JobVersion: core.StateVersion(ver), CreatedAt: when}
	if readValidity(ctx, tx, &r) != nil || r.Validate() != nil {
		return bad()
	}
	lease, e := readNonceLease(ctx, tx, evm.NonceLeaseRef{Wallet: ref.Wallet, RequestID: ref.RequestID})
	if e != nil {
		return bad()
	}
	initial := j
	initial.State = txmodel.IntentReceived
	initial.PlanState = txmodel.PlanAbsent
	initial.Plan = txmodel.PlanCommitment{}
	initial.Version = 1
	initial.UpdatedAt = initial.CreatedAt
	if lease.Generation != r.NonceGeneration || lease.Nonce != r.Plan.Parameters().Nonce || lease.Account.Environment != ref.Environment || lease.Account.Chain != j.Binding.Selection.Chain || lease.AddressID != j.Binding.AddressID || lease.RequestHash != evm.NonceRequestHash(initial, evm.PlanVersion) {
		return bad()
	}
	current, e := readTransactionJob(ctx, tx, ref)
	if e != nil || !immutableJob(j, current) || current.Version < j.Version || current.UpdatedAt.Before(j.UpdatedAt) {
		return bad()
	}
	op, e := readOperation(ctx, tx, r.Operation)
	if e != nil || op.Kind != core.OperationAuthenticatedRequest || op.State != core.OperationRunning && op.State != core.OperationSucceeded {
		return bad()
	}
	if op.State == core.OperationSucceeded {
		receipt, e := json.Marshal(r.Receipt())
		if e != nil || !bytes.Equal(receipt, op.Result) {
			return bad()
		}
	}
	return r, nil
}
func (r *transactionRepository) GetPrepared(ctx context.Context, ref txmodel.JobRef) (out evm.PreparedRecord, err error) {
	err = r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if ref.Validate() != nil {
			return core.ErrInvalidArgument
		}
		if _, e := requireInstance(ctx, tx, ref.Wallet.InstanceID); e != nil {
			return e
		}
		var e error
		out, e = readPrepared(ctx, tx, ref)
		return e
	})
	if err != nil {
		return evm.PreparedRecord{}, err
	}
	return out, nil
}
func (r *transactionRepository) FindPrepared(ctx context.Context, key evm.PrepareKey) (out evm.PreparedRecord, err error) {
	err = r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if e := checkTransactionTables(ctx, tx); e != nil {
			return e
		}
		if key.Validate() != nil {
			return core.ErrInvalidArgument
		}
		instance, e := requireInstance(ctx, tx, key.Wallet.InstanceID)
		if e != nil {
			return e
		}
		if instance.Environment != key.Environment {
			return core.ErrScopeMismatch
		}
		var requestID string
		e = tx.QueryRowContext(ctx, "SELECT request_id FROM main.transaction_plans_v2 WHERE instance_id=? AND wallet_id=? AND agent_id=? AND credential_version=? AND idempotency_key=?", key.Wallet.InstanceID, key.Wallet.WalletID, key.AgentID, int64(key.CredentialVersion), key.IdempotencyKey).Scan(&requestID)
		if e != nil {
			return rowError(e)
		}
		out, e = readPrepared(ctx, tx, txmodel.JobRef{Environment: key.Environment, Wallet: key.Wallet, RequestID: requestID})
		return e
	})
	if err != nil {
		return evm.PreparedRecord{}, err
	}
	return out, nil
}
func (r *transactionRepository) GetJob(ctx context.Context, ref txmodel.JobRef) (out txmodel.Job, err error) {
	err = r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if ref.Validate() != nil {
			return core.ErrInvalidArgument
		}
		if _, e := readPrepared(ctx, tx, ref); e != nil {
			return e
		}
		var e error
		out, e = readTransactionJob(ctx, tx, ref)
		return e
	})
	if err != nil {
		return txmodel.Job{}, err
	}
	return out, nil
}
func (r *transactionRepository) CreatePrepared(ctx context.Context, v evm.PreparedRecord) error {
	return r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if e := checkTransactionTables(ctx, tx); e != nil {
			return e
		}
		if e := v.Validate(); e != nil {
			return e
		}
		if v.ValidUntil.IsZero() {
			return core.ErrInvalidArgument
		}
		// A duplicate request is a business rejection before ANY write.
		var count int
		e := tx.QueryRowContext(ctx, "SELECT count(*) FROM main.transaction_plans_v2 WHERE instance_id=? AND (request_id=? OR (wallet_id=? AND agent_id=? AND credential_version=? AND idempotency_key=?))", v.Job.Ref.Wallet.InstanceID, v.Job.Ref.RequestID, v.Key().Wallet.WalletID, v.Key().AgentID, int64(v.Key().CredentialVersion), v.Key().IdempotencyKey).Scan(&count)
		if e != nil {
			return e
		}
		if count != 0 {
			return core.ErrAlreadyExists
		}
		lease, e := readNonceLease(ctx, tx, evm.NonceLeaseRef{Wallet: v.Job.Ref.Wallet, RequestID: v.Job.Ref.RequestID})
		if e != nil {
			return e
		}
		owner, e := nonceOwner(ctx, tx, lease.Account, true)
		if e != nil {
			return e
		}
		if lease.Nonce != v.Plan.Parameters().Nonce || owner.PlanBinding() != v.Job.Binding || lease.Account.Address != v.Plan.Parameters().From || lease.Account.Environment != v.Job.Ref.Environment {
			return core.ErrScopeMismatch
		}
		ic, e := codec.NewEVMIntentCodec()
		if e != nil {
			return e
		}
		pc, e := codec.NewEVMPlanCodec()
		if e != nil {
			return e
		}
		proofCodec, e := codec.New()
		if e != nil {
			return e
		}
		intent, e := ic.EncodeIntent(v.Intent)
		if e != nil {
			return e
		}
		plan, e := pc.EncodePlan(v.Plan)
		if e != nil {
			return e
		}
		proof, e := proofCodec.EncodeSignedAgentRequest(v.Proof)
		if e != nil {
			return e
		}
		ih, e := ic.HashIntent(v.Intent)
		if e != nil {
			return e
		}
		ph, e := pc.HashPlan(v.Plan)
		if e != nil {
			return e
		}
		if ih != v.Proof.Message.Header.BodyHash || ph != v.Job.Plan.Hash {
			return core.ErrInvalidArgument
		}
		initial := v.Job
		initial.State = txmodel.IntentReceived
		initial.PlanState = txmodel.PlanAbsent
		initial.Plan = txmodel.PlanCommitment{}
		initial.Version = 1
		initial.UpdatedAt = initial.CreatedAt
		if lease.Generation != v.NonceGeneration || lease.RequestHash != evm.NonceRequestHash(initial, evm.PlanVersion) {
			return core.ErrScopeMismatch
		}
		op, e := readOperation(ctx, tx, v.Operation)
		if e != nil {
			return e
		}
		if op.Kind != core.OperationAuthenticatedRequest || op.State != core.OperationRunning {
			return core.ErrInvalidTransition
		}
		job, e := json.Marshal(v.Job)
		if e != nil || len(job) > 16384 {
			return core.ErrInvalidArgument
		}
		j := v.Job
		at := j.UpdatedAt.UTC().Format(businessTimeLayout)
		_, e = tx.ExecContext(ctx, "INSERT INTO main.transaction_jobs_v2(instance_id,request_id,wallet_id,environment,state,plan_state,version,created_at,updated_at,job) VALUES(?,?,?,?,?,?,?,?,?,?)", j.Ref.Wallet.InstanceID, j.Ref.RequestID, j.Ref.Wallet.WalletID, j.Ref.Environment, j.State, j.PlanState, int64(j.Version), j.CreatedAt.UTC().Format(businessTimeLayout), at, job)
		if e != nil {
			return core.ErrStorageFailure
		}
		args := []any{j.Ref.Wallet.InstanceID, j.Ref.RequestID, j.Ref.Wallet.WalletID, j.Ref.Environment, j.Plan.SchemaVersion, ph[:], ih[:], j.Agent.Credential.AgentID, int64(j.Agent.Credential.CredentialVersion), int64(j.Agent.BindingVersion), v.Key().IdempotencyKey, v.Proof.Message.Request.RequestID, v.Operation.OperationID, job, intent, plan, proof, v.Event.ID, at, int64(v.NonceGeneration)}
		_, e = tx.ExecContext(ctx, "INSERT INTO main.transaction_plans_v2("+preparedColumns+") VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", args...)
		if e != nil {
			return core.ErrStorageFailure
		}
		_, e = tx.ExecContext(ctx, "INSERT INTO main.transaction_events_v2(instance_id,event_id,wallet_id,request_id,sequence,kind,plan_hash,job_version,created_at) VALUES(?,?,?,?,?,?,?,?,?)", j.Ref.Wallet.InstanceID, v.Event.ID, j.Ref.Wallet.WalletID, j.Ref.RequestID, 1, "PREPARED", ph[:], 2, at)
		if e != nil {
			return core.ErrStorageFailure
		}

		_, e = tx.ExecContext(ctx, "INSERT INTO main.transaction_validities(instance_id,request_id,generation,valid_until) VALUES(?,?,?,?)", j.Ref.Wallet.InstanceID, j.Ref.RequestID, int64(v.NonceGeneration), v.ValidUntil.UTC().Format(businessTimeLayout))
		if e != nil {
			return core.ErrStorageFailure
		}
		return nil
	})
}
func (r *transactionRepository) CompareAndSet(ctx context.Context, expected txmodel.Expected, next txmodel.Job, kind txmodel.TransitionKind) error {
	return r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if next.Ref.Validate() != nil {
			return core.ErrInvalidArgument
		}
		// Only Quota.LockExposure may register a new signing attempt.
		if next.State == txmodel.SigningPending {
			return core.ErrInvalidTransition
		}
		prepared, e := readPrepared(ctx, tx, next.Ref)
		if e != nil {
			return e
		}
		if next.State == txmodel.AgentConfirmed {
			if !prepared.ValidUntil.IsZero() && (!time.Now().UTC().Before(prepared.ValidUntil) || !next.UpdatedAt.Before(prepared.ValidUntil)) {
				return core.ErrInvalidTransition
			}
			lease, e := readNonceLease(ctx, tx, evm.NonceLeaseRef{Wallet: next.Ref.Wallet, RequestID: next.Ref.RequestID})
			if e != nil {
				return e
			}
			slot, e := readNonceSlot(ctx, tx, lease.Account, lease.Nonce)
			if e != nil {
				return e
			}
			if slot.State != evm.NonceReserved || slot.Lease != lease.Ref || slot.Generation != prepared.NonceGeneration {
				return core.ErrVersionConflict
			}
		}
		current, e := readTransactionJob(ctx, tx, next.Ref)
		if e != nil {
			return e
		}
		if e = current.ValidateUpdate(expected, next, kind); e != nil {
			return e
		}
		raw, e := json.Marshal(next)
		if e != nil || len(raw) > 16384 {
			return core.ErrInvalidArgument
		}
		result, e := tx.ExecContext(ctx, "UPDATE main.transaction_jobs_v2 SET state=?,plan_state=?,version=?,updated_at=?,job=? WHERE instance_id=? AND request_id=? AND state=? AND plan_state=? AND version=?", next.State, next.PlanState, int64(next.Version), next.UpdatedAt.UTC().Format(businessTimeLayout), raw, next.Ref.Wallet.InstanceID, next.Ref.RequestID, expected.State, expected.PlanState, int64(expected.Version))
		if e != nil {
			return e
		}
		if e = exactlyOne(result); e != nil {
			return core.ErrVersionConflict
		}
		return nil
	})
}
