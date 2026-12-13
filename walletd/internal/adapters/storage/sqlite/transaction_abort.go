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
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	"time"
)

func readValidity(ctx context.Context, tx *sql.Tx, r *evm.PreparedRecord) error {
	var deadline sql.NullString
	var gen int64
	e := tx.QueryRowContext(ctx, "SELECT generation,valid_until FROM main.transaction_validities WHERE instance_id=? AND request_id=?", r.Job.Ref.Wallet.InstanceID, r.Job.Ref.RequestID).Scan(&gen, &deadline)
	if e != nil || gen != int64(r.NonceGeneration) {
		return core.ErrStorageFailure
	}
	if deadline.Valid {
		r.ValidUntil, e = storedTime(deadline.String)
		if e != nil || !r.ValidUntil.After(r.Job.UpdatedAt) {
			return core.ErrStorageFailure
		}
	}
	return nil
}
func abortWire(q evm.AbortRequest) (raw []byte, header identity.MessageHeader, actor identity.PrincipalType, principal string, err error) {
	c, e := codec.New()
	if e != nil {
		err = e
		return
	}
	if q.Agent != nil {
		raw, err = c.EncodeSignedAgentRequest(*q.Agent)
		header = q.Agent.Message.Header
		actor = identity.PrincipalAgent
		principal = q.Agent.Message.AgentID
	} else if q.Owner != nil {
		raw, err = c.EncodeSignedOwnerCommand(*q.Owner)
		header = q.Owner.Message.Header
		actor = identity.PrincipalOwner
		principal = string(q.Body.Ref.Wallet.InstanceID)
	} else {
		err = core.ErrInvalidArgument
	}
	return
}
func authenticatedEnvelopeHash(d identity.MessageDomain, wire []byte) [32]byte {
	return identity.ProofDigest(d, wire)
}
func readAbortEvent(ctx context.Context, tx *sql.Tx, ref model.JobRef, c evm.NonceReleaseCheckpoint) (evm.AbortBody, error) {
	var body, proof []byte
	var actor identity.PrincipalType
	e := tx.QueryRowContext(ctx, "SELECT body,principal_type,proof FROM main.transaction_abort_events WHERE instance_id=? AND request_id=?", ref.Wallet.InstanceID, ref.RequestID).Scan(&body, &actor, &proof)
	if e != nil {
		return evm.AbortBody{}, core.ErrStorageFailure
	}
	ac, e := codec.NewEVMAbortCodec()
	if e != nil {
		return evm.AbortBody{}, e
	}
	target, e := ac.DecodeAbort(body)
	if e != nil || target.Ref != ref || target.Generation != c.Generation || target.JobVersion+1 != c.JobVersion {
		return evm.AbortBody{}, core.ErrStorageFailure
	}
	pc, e := codec.New()
	if e != nil {
		return evm.AbortBody{}, e
	}
	q := evm.AbortRequest{Body: target}
	switch actor {
	case identity.PrincipalAgent:
		p, x := pc.DecodeSignedAgentRequest(proof)
		if x != nil {
			return evm.AbortBody{}, core.ErrStorageFailure
		}
		q.Agent = &p
	case identity.PrincipalOwner:
		p, x := pc.DecodeSignedOwnerCommand(proof)
		if x != nil {
			return evm.AbortBody{}, core.ErrStorageFailure
		}
		q.Owner = &p
	default:
		return evm.AbortBody{}, core.ErrStorageFailure
	}
	// Historical signature verification uses the exact retained credential,
	// independently of whether that credential is still active today.
	sig, e := signatures.New(pc)
	if e != nil {
		return evm.AbortBody{}, e
	}
	if q.Agent != nil {
		key, x := replacementAgent(ctx, tx, identity.AgentCredentialRef{Wallet: ref.Wallet, AgentID: q.Agent.Message.AgentID, CredentialVersion: identity.CredentialVersion(q.Agent.Message.Header.CredentialVersion)}, false)
		if x != nil || sig.VerifyAgentRequest(ctx, key.Key.PublicKey, *q.Agent) != nil {
			return evm.AbortBody{}, core.ErrStorageFailure
		}
	} else {
		key, x := getOwner(ctx, tx, identity.OwnerCredentialRef{InstanceID: ref.Wallet.InstanceID, CredentialVersion: identity.CredentialVersion(q.Owner.Message.Header.CredentialVersion)})
		if x != nil || sig.VerifyOwnerCommand(ctx, key.Key.PublicKey, *q.Owner) != nil {
			return evm.AbortBody{}, core.ErrStorageFailure
		}
	}
	_, h, _, principal, e := abortWire(q)
	hash, x := ac.HashAbort(target)
	expectedType := evm.CancelBodyType
	if actor == identity.PrincipalOwner {
		expectedType = evm.OwnerAbortBodyType
	}
	if e != nil || x != nil || h.BodyHash != hash || h.BodyType != expectedType || h.Environment != ref.Environment || h.Resource != (identity.MessageResource{Kind: identity.ResourceWallet, InstanceID: ref.Wallet.InstanceID, WalletID: ref.Wallet.WalletID}) || authenticatedEnvelopeHash(h.Domain, proof) != c.ProofHash {
		return evm.AbortBody{}, core.ErrStorageFailure
	}
	j, e := readTransactionJob(ctx, tx, ref)
	want := model.Cancelled
	if target.Reason == evm.AbortExpire {
		want = model.Expired
		var deadline sql.NullString
		var generation int64
		if e := tx.QueryRowContext(ctx, "SELECT generation,valid_until FROM main.transaction_validities WHERE instance_id=? AND request_id=?", ref.Wallet.InstanceID, ref.RequestID).Scan(&generation, &deadline); e != nil {
			return evm.AbortBody{}, core.ErrStorageFailure
		}
		var until time.Time
		var e error
		if deadline.Valid {
			until, e = storedTime(deadline.String)
		}
		if e == nil {
			until, e = quotaAbortDeadline(ctx, tx, ref, until)
		}

		if e != nil || until.IsZero() || generation != int64(target.Generation) || c.ReleasedAt.Before(until) {
			return evm.AbortBody{}, core.ErrStorageFailure
		}
	}
	if e != nil || j.Plan.Hash != target.PlanHash || j.State != want || j.Version != c.JobVersion || j.PlanState != model.PlanInvalidated || j.Attempt != (model.SigningAttempt{}) || !j.UpdatedAt.Equal(c.ReleasedAt) {
		return evm.AbortBody{}, core.ErrStorageFailure
	}
	if actor == identity.PrincipalAgent && (principal != j.Agent.Credential.AgentID || h.CredentialVersion != core.StateVersion(j.Agent.Credential.CredentialVersion) || h.KeyID != j.Agent.KeyID) {
		return evm.AbortBody{}, core.ErrStorageFailure
	}
	var matches int
	e = tx.QueryRowContext(ctx, "SELECT count(*) FROM main.replay_records WHERE instance_id=? AND wallet_id=? AND operation_id=? AND proof_hash=? AND principal_type=? AND principal_id=? AND credential_version=?", ref.Wallet.InstanceID, ref.Wallet.WalletID, c.Operation.OperationID, c.ProofHash[:], actor, principal, int64(h.CredentialVersion)).Scan(&matches)
	if e != nil || matches < 1 {
		return evm.AbortBody{}, core.ErrStorageFailure
	}
	return target, nil
}
func readAbortCheckpoint(ctx context.Context, tx *sql.Tx, ref model.JobRef) (c evm.NonceReleaseCheckpoint, err error) {
	var gen, ver int64
	var proof []byte
	var at string
	err = tx.QueryRowContext(ctx, "SELECT wallet_id,generation,job_version,operation_id,proof_hash,released_at FROM main.nonce_release_checkpoints WHERE instance_id=? AND request_id=?", ref.Wallet.InstanceID, ref.RequestID).Scan(&c.Lease.Wallet.WalletID, &gen, &ver, &c.Operation.OperationID, &proof, &at)
	if err != nil {
		return c, rowError(err)
	}
	c.Lease.Wallet.InstanceID = ref.Wallet.InstanceID
	c.Lease.RequestID = ref.RequestID
	c.Generation = core.StateVersion(gen)
	c.JobVersion = core.StateVersion(ver)
	c.Operation.Scope = core.OperationScope{InstanceID: ref.Wallet.InstanceID, WalletID: ref.Wallet.WalletID}
	c.ReleasedAt, err = storedTime(at)
	if err != nil || len(proof) != 32 {
		return evm.NonceReleaseCheckpoint{}, core.ErrStorageFailure
	}
	copy(c.ProofHash[:], proof)
	if c.Validate() != nil || c.Lease.Wallet != ref.Wallet {
		return evm.NonceReleaseCheckpoint{}, core.ErrStorageFailure
	}
	op, e := readOperation(ctx, tx, c.Operation)
	raw, _ := json.Marshal(c)
	if e != nil || op.State != core.OperationSucceeded || op.Kind != core.OperationAuthenticatedRequest || !bytes.Equal(raw, op.Result) {
		return evm.NonceReleaseCheckpoint{}, core.ErrStorageFailure
	}
	_, err = readAbortEvent(ctx, tx, ref, c)
	return
}

// Abort joins Replay's UOW. Any failure after the first mutation poisons it.
func (r *transactionRepository) Abort(ctx context.Context, q evm.AbortRequest, op core.OperationRef, now time.Time) (out evm.NonceReleaseCheckpoint, err error) {
	err = r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if q.Validate() != nil || op.Validate() != nil || !core.ValidTime(now) {
			return core.ErrInvalidArgument
		}
		ac, e := codec.NewEVMAbortCodec()
		if e != nil {
			return e
		}
		hash, e := ac.HashAbort(q.Body)
		if e != nil {
			return e
		}
		wire, h, actor, principal, e := abortWire(q)
		if e != nil {
			return e
		}
		action := identity.ActionTransactionCancel
		if actor == identity.PrincipalOwner {
			action = identity.ActionTransactionAbort
		}
		rule, _ := action.Permission()
		if h.BodyHash != hash || h.BodyType != rule.BodyType || h.Domain != rule.Domain || h.Environment != q.Body.Ref.Environment || h.Resource != (identity.MessageResource{Kind: identity.ResourceWallet, InstanceID: q.Body.Ref.Wallet.InstanceID, WalletID: q.Body.Ref.Wallet.WalletID}) || op.Scope != (core.OperationScope{InstanceID: q.Body.Ref.Wallet.InstanceID, WalletID: q.Body.Ref.Wallet.WalletID}) {
			return core.ErrAuthenticationFailed
		}
		// Storage receives public evidence only. Require Replay's exact consumed
		// authenticated proof in this UOW rather than persisting an opaque principal.
		proofHash := authenticatedEnvelopeHash(h.Domain, wire)
		var consumed int
		e = tx.QueryRowContext(ctx, "SELECT count(*) FROM main.replay_records WHERE instance_id=? AND wallet_id=? AND operation_id=? AND proof_hash=? AND principal_type=? AND principal_id=? AND credential_version=?", q.Body.Ref.Wallet.InstanceID, q.Body.Ref.Wallet.WalletID, op.OperationID, proofHash[:], actor, principal, int64(h.CredentialVersion)).Scan(&consumed)
		if e != nil || consumed != 1 {
			return core.ErrAuthenticationFailed
		}
		pc, e := codec.New()
		if e != nil {
			return e
		}
		sig, e := signatures.New(pc)
		if e != nil {
			return e
		}
		var binding core.StateVersion
		if actor == identity.PrincipalAgent {
			key, x := replacementAgent(ctx, tx, identity.AgentCredentialRef{Wallet: q.Body.Ref.Wallet, AgentID: principal, CredentialVersion: identity.CredentialVersion(h.CredentialVersion)}, true)
			if x != nil || key.Status != identity.CredentialActive || key.Key.KeyID != h.KeyID || sig.VerifyAgentRequest(ctx, key.Key.PublicKey, *q.Agent) != nil {
				return core.ErrAuthenticationFailed
			}
			binding = key.BindingVersion
		} else {
			key, x := getOwner(ctx, tx, identity.OwnerCredentialRef{InstanceID: q.Body.Ref.Wallet.InstanceID, CredentialVersion: identity.CredentialVersion(h.CredentialVersion)})
			if x != nil || key.Status != identity.CredentialActive || key.Key.KeyID != h.KeyID || sig.VerifyOwnerCommand(ctx, key.Key.PublicKey, *q.Owner) != nil {
				return core.ErrAuthenticationFailed
			}
		}

		prepared, e := readPrepared(ctx, tx, q.Body.Ref)
		if e != nil {
			return e
		}
		if q.Body.PlanHash != prepared.Job.Plan.Hash || q.Body.Generation != prepared.NonceGeneration {
			return core.ErrScopeMismatch
		}
		if actor == identity.PrincipalAgent && (principal != prepared.Job.Agent.Credential.AgentID || identity.CredentialVersion(h.CredentialVersion) != prepared.Job.Agent.Credential.CredentialVersion || binding != prepared.Job.Agent.BindingVersion || h.KeyID != prepared.Job.Agent.KeyID) {
			return core.ErrScopeMismatch
		}
		// Check the original target before changing ownership; today's slot may belong to C.
		previous, e := readAbortCheckpoint(ctx, tx, q.Body.Ref)
		if e == nil {
			body, e := readAbortEvent(ctx, tx, q.Body.Ref, previous)
			if e != nil {
				return e
			}
			if body != q.Body {
				return core.ErrIdempotencyConflict
			}
			out = previous
			return nil
		}
		if !errors.Is(e, core.ErrNotFound) {
			return e
		}
		current, e := readTransactionJob(ctx, tx, q.Body.Ref)
		if e != nil {
			return e
		}
		if current.Version != q.Body.JobVersion {
			return core.ErrVersionConflict
		}
		// A confirmed MPC job may already have reserved on B. Releasing A's
		// slot here would race the independent remote signing workflow.
		if current.Binding.BackendID == wallet.MPCBackendID && current.State != model.Prepared {
			rec, e := readPeerRecord(ctx, tx, current.Ref.Wallet.InstanceID, peering.PaymentRecovery, peering.PaymentRecoveryID(current.Ref.Wallet, current.Ref.RequestID))
			if errors.Is(e, core.ErrNotFound) {
				return core.ErrInvalidTransition
			}
			if e != nil {
				return e
			}
			var evidence peering.PaymentRecoveryEvidence
			if rec.Body.State != "CLOSED" || json.Unmarshal(rec.Body.Payload, &evidence) != nil || evidence.Plan != [32]byte(current.Plan.Hash) || evidence.Wallet != current.Ref.Wallet.WalletID || len(evidence.Receipt) == 0 || prepared.ValidUntil.IsZero() || now.Before(prepared.ValidUntil) {
				return core.ErrInvalidTransition
			}
		}
		if current.State != model.Prepared && current.State != model.AgentConfirmed || current.Attempt != (model.SigningAttempt{}) || current.Result != (model.SigningResult{}) {
			return core.ErrInvalidTransition
		}
		deadline, e := effectiveAbortDeadline(ctx, tx, prepared)
		if e != nil {
			return e
		}
		if q.Body.Reason == evm.AbortExpire && (deadline.IsZero() || now.Before(deadline)) {
			return core.ErrInvalidTransition
		}
		lease, e := readNonceLease(ctx, tx, evm.NonceLeaseRef{Wallet: current.Ref.Wallet, RequestID: current.Ref.RequestID})
		if e != nil {
			return e
		}
		slot, e := readNonceSlot(ctx, tx, lease.Account, lease.Nonce)
		if e != nil {
			return e
		}
		if slot.Lease != lease.Ref || slot.Generation != q.Body.Generation || slot.State != evm.NonceReserved {
			return core.ErrVersionConflict
		}
		cursor, e := readNonceCursor(ctx, tx, lease.Account)
		if e != nil {
			return e
		}
		if uint64(slot.Version) >= core.MaxVersion || uint64(cursor.Version) >= core.MaxVersion {
			return core.ErrInvalidTransition
		}
		operation, e := readOperation(ctx, tx, op)
		if e != nil {
			return e
		}
		if operation.Kind != core.OperationAuthenticatedRequest || operation.State != core.OperationRunning {
			return core.ErrInvalidTransition
		}
		next := current
		next.Version++
		next.UpdatedAt = now
		next.PlanState = model.PlanInvalidated
		next.State = model.Cancelled
		if q.Body.Reason == evm.AbortExpire {
			next.State = model.Expired
		}
		if e = current.ValidateUpdate(current.Expected(), next, model.Progress); e != nil {
			return e
		}
		raw, e := json.Marshal(next)
		if e != nil {
			return e
		}
		if e = releaseQuotaForAbort(ctx, tx, current.Ref, now); e != nil {
			return e
		}
		at := now.UTC().Format(businessTimeLayout)
		result, e := tx.ExecContext(ctx, "UPDATE main.transaction_jobs_v2 SET state=?,plan_state=?,version=?,updated_at=?,job=? WHERE instance_id=? AND request_id=? AND version=? AND state=? AND plan_state=?", next.State, next.PlanState, int64(next.Version), at, raw, current.Ref.Wallet.InstanceID, current.Ref.RequestID, int64(current.Version), current.State, current.PlanState)
		if e != nil {
			return core.ErrStorageFailure
		}
		if exactlyOne(result) != nil {
			return core.ErrStorageFailure
		}
		out = evm.NonceReleaseCheckpoint{Lease: lease.Ref, Generation: lease.Generation, JobVersion: next.Version, Operation: op, ProofHash: proofHash, ReleasedAt: now}
		_, e = tx.ExecContext(ctx, "INSERT INTO main.nonce_release_checkpoints(instance_id,request_id,wallet_id,generation,job_version,operation_id,proof_hash,released_at) VALUES(?,?,?,?,?,?,?,?)", lease.Ref.Wallet.InstanceID, lease.Ref.RequestID, lease.Ref.Wallet.WalletID, int64(out.Generation), int64(out.JobVersion), op.OperationID, out.ProofHash[:], at)
		if e != nil {
			return core.ErrStorageFailure
		}
		body, e := ac.EncodeAbort(q.Body)
		if e != nil {
			return core.ErrStorageFailure
		}
		_, e = tx.ExecContext(ctx, "INSERT INTO main.transaction_abort_events(instance_id,request_id,body,principal_type,proof) VALUES(?,?,?,?,?)", lease.Ref.Wallet.InstanceID, lease.Ref.RequestID, body, actor, wire)
		if e != nil {
			return core.ErrStorageFailure
		}
		normalized, _ := lease.Account.Address.Hex()
		n, _ := lease.Nonce.Uint64()
		result, e = tx.ExecContext(ctx, "UPDATE main.nonce_slots SET state='REUSABLE',version=version+1 WHERE instance_id=? AND chain_namespace=? AND chain_id=? AND normalized_address=? AND nonce=? AND request_id=? AND generation=? AND version=? AND state='RESERVED'", lease.Account.InstanceID, lease.Account.Chain.Namespace, lease.Account.Chain.Reference, normalized, nonceInteger(n), lease.Ref.RequestID, int64(lease.Generation), int64(slot.Version))
		if e != nil || exactlyOne(result) != nil {
			return core.ErrStorageFailure
		}
		result, e = tx.ExecContext(ctx, "UPDATE main.nonce_accounts_v2 SET version=version+1 WHERE instance_id=? AND chain_namespace=? AND chain_id=? AND normalized_address=? AND version=?", lease.Account.InstanceID, lease.Account.Chain.Namespace, lease.Account.Chain.Reference, normalized, int64(cursor.Version))
		if e != nil || exactlyOne(result) != nil {
			return core.ErrStorageFailure
		}
		return nil
	})
	if err != nil {
		return evm.NonceReleaseCheckpoint{}, err
	}
	return out, nil
}

func (r *transactionRepository) GetAbort(ctx context.Context, ref model.JobRef) (out evm.NonceReleaseCheckpoint, err error) {
	err = r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if ref.Validate() != nil {
			return core.ErrInvalidArgument
		}
		if _, e := requireInstance(ctx, tx, ref.Wallet.InstanceID); e != nil {
			return e
		}
		if e := checkTransactionTables(ctx, tx); e != nil {
			return e
		}
		var e error
		out, e = readAbortCheckpoint(ctx, tx, ref)
		return e
	})
	if err != nil {
		return evm.NonceReleaseCheckpoint{}, err
	}
	return out, nil
}
