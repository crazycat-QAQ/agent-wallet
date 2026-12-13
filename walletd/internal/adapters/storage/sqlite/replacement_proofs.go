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
	quota "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/replacement"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	"slices"
	"time"
)

type replacementRepository struct{ scope *transactionScope }

func replacementProofWire(p model.Proof) ([]byte, error) {
	pc, e := canonical.New()
	if e != nil {
		return nil, e
	}
	if p.Agent != nil {
		return pc.EncodeSignedAgentRequest(*p.Agent)
	}
	if p.Owner != nil {
		return pc.EncodeSignedOwnerCommand(*p.Owner)
	}
	return nil, core.ErrInvalidArgument
}
func replacementProofHash(p model.Proof) ([32]byte, error) {
	wire, e := replacementProofWire(p)
	if e != nil {
		return [32]byte{}, e
	}
	return authenticatedEnvelopeHash(p.Header().Domain, wire), nil
}
func replacementPrincipal(p model.Proof, ref job.JobRef) string {
	if p.Agent != nil {
		return p.Agent.Message.AgentID
	}
	return string(ref.Wallet.InstanceID)
}
func verifyReplacementProof(ctx context.Context, tx *sql.Tx, p model.Proof, ref job.JobRef, hash [32]byte, action identity.APIAction, op core.OperationRef, at time.Time, active, running bool) error {
	if p.Validate() != nil || ref.Validate() != nil || op.Validate() != nil {
		return core.ErrInvalidArgument
	}
	rule, ok := action.Permission()
	h := p.Header()
	if !ok || rule.Principal != p.Principal() || h.BodyType != rule.BodyType || h.Domain != rule.Domain || h.Environment != ref.Environment || h.Resource != (identity.MessageResource{Kind: identity.ResourceWallet, InstanceID: ref.Wallet.InstanceID, WalletID: ref.Wallet.WalletID}) || h.BodyHash != identity.MessageDigest(hash) || op.Scope != (core.OperationScope{InstanceID: ref.Wallet.InstanceID, WalletID: ref.Wallet.WalletID}) {
		return core.ErrAuthenticationFailed
	}
	if e := localReplacementWallet(ctx, tx, ref); e != nil {
		return e
	}
	pc, e := canonical.New()
	if e != nil {
		return e
	}
	sig, e := crypt.New(pc)
	if e != nil {
		return e
	}
	var issued, expiry identity.MessageTime
	var message, session string
	var sequence uint64
	var signing identity.MessageDigest
	if p.Agent != nil {
		a, e := replacementAgent(ctx, tx, identity.AgentCredentialRef{Wallet: ref.Wallet, AgentID: p.Agent.Message.AgentID, CredentialVersion: identity.CredentialVersion(h.CredentialVersion)}, active)
		if e != nil || a.Key.KeyID != h.KeyID {
			return core.ErrAuthenticationFailed
		}
		if active {
			latest := a
			host, e := requireInstance(ctx, tx, ref.Wallet.InstanceID)
			if e != nil {
				return e
			}
			w, e := readWallet(ctx, tx, ref.Wallet, host)
			if e != nil {
				return e
			}
			if w.Mode == core.WalletLocalHD {
				latest, e = latestAgentBinding(ctx, tx, ref.Wallet)
			}
			if e != nil || latest.Ref != a.Ref || latest.BindingVersion != a.BindingVersion || a.Status != identity.CredentialActive || !slices.Contains(a.Scopes, rule.AgentScope) {
				return core.ErrAuthorizationDenied
			}
		}
		if e = sig.VerifyAgentRequest(ctx, a.Key.PublicKey, *p.Agent); e != nil {
			return e
		}
		issued = p.Agent.Message.Replay.IssuedAt
		expiry = p.Agent.Message.Replay.Expiry
		message = p.Agent.Message.Replay.MessageID
		session = p.Agent.Message.Replay.SessionID
		sequence = p.Agent.Message.Replay.Sequence
		signing, e = pc.HashAgentRequest(p.Agent.Message)
		if e != nil {
			return e
		}
	} else {
		a, e := getOwner(ctx, tx, identity.OwnerCredentialRef{InstanceID: ref.Wallet.InstanceID, CredentialVersion: identity.CredentialVersion(h.CredentialVersion)})
		if e != nil || a.Key.KeyID != h.KeyID {
			return core.ErrAuthenticationFailed
		}
		if active {
			current, e := activeOwner(ctx, tx, ref.Wallet.InstanceID)
			if e != nil || current.Ref != a.Ref || a.Status != identity.CredentialActive {
				return core.ErrAuthorizationDenied
			}
		}
		if e = sig.VerifyOwnerCommand(ctx, a.Key.PublicKey, *p.Owner); e != nil {
			return e
		}
		issued = p.Owner.Message.IssuedAt
		expiry = p.Owner.Message.Expiry
		message = p.Owner.Message.MessageID
		sequence = p.Owner.Message.CommandSequence
		signing, e = pc.HashOwnerCommand(p.Owner.Message)
		if e != nil {
			return e
		}
	}
	if !core.ValidTime(at) || at.Before(time.UnixMilli(int64(issued)).Add(-30*time.Second)) || at.After(time.UnixMilli(int64(expiry))) {
		return core.ErrAuthenticationExpired
	}
	wire, e := replacementProofWire(p)
	if e != nil {
		return e
	}
	proofHash := authenticatedEnvelopeHash(h.Domain, wire)
	rr, e := readReplay(ctx, tx, identity.ReplayRef{Subject: identity.ReplaySubject{InstanceID: ref.Wallet.InstanceID, WalletID: func() core.WalletID {
		if p.Agent != nil {
			return ref.Wallet.WalletID
		}
		return ""
	}(), Kind: p.Principal(), PrincipalID: replacementPrincipal(p, ref), CredentialVersion: identity.CredentialVersion(h.CredentialVersion)}, MessageID: message})
	if e != nil || rr.OperationID != op.OperationID || rr.SigningHash != signing || rr.ProofHash != identity.MessageDigest(proofHash) || rr.Domain != h.Domain || rr.Proof.Sequence != sequence || p.Agent != nil && rr.Proof.SessionID != session {
		return core.ErrAuthenticationFailed
	}
	operation, e := readOperation(ctx, tx, op)
	want := core.OperationSucceeded
	if running {
		want = core.OperationRunning
	}
	if e != nil || operation.Kind != core.OperationAuthenticatedRequest || operation.State != want {
		return core.ErrInvalidTransition
	}
	return nil
}

// These helpers inspect retained/current credentials without opening a UOW.
func activeOwner(ctx context.Context, tx *sql.Tx, id core.InstanceID) (identity.OwnerCredential, error) {
	var version int64
	e := tx.QueryRowContext(ctx, "SELECT credential_version FROM main.owner_credentials WHERE instance_id=? AND status='ACTIVE'", id).Scan(&version)
	if e != nil {
		return identity.OwnerCredential{}, rowError(e)
	}
	return getOwner(ctx, tx, identity.OwnerCredentialRef{InstanceID: id, CredentialVersion: identity.CredentialVersion(version)})
}
func latestAgentBinding(ctx context.Context, tx *sql.Tx, w core.WalletRef) (identity.AgentCredential, error) {
	var id string
	var version int64
	e := tx.QueryRowContext(ctx, "SELECT agent_id,credential_version FROM main.agent_credentials WHERE instance_id=? AND wallet_id=? ORDER BY binding_version DESC,credential_version DESC LIMIT 1", w.InstanceID, w.WalletID).Scan(&id, &version)
	if e != nil {
		return identity.AgentCredential{}, rowError(e)
	}
	return getAgent(ctx, tx, identity.AgentCredentialRef{Wallet: w, AgentID: id, CredentialVersion: identity.CredentialVersion(version)})
}
func readReplacement(ctx context.Context, tx *sql.Tx, ref job.JobRef) (out model.Record, err error) {
	if ref.Validate() != nil {
		return out, core.ErrInvalidArgument
	}
	var wallet, anchor, state, principal, id, idem string
	var version, generation, credential int64
	var hash, raw []byte
	e := tx.QueryRowContext(ctx, "SELECT wallet_id,anchor_request_id,generation,state,version,plan_hash,encoded,principal_type,principal_id,credential_version,idempotency_key FROM main.replacement_records WHERE instance_id=? AND request_id=?", ref.Wallet.InstanceID, ref.RequestID).Scan(&wallet, &anchor, &generation, &state, &version, &hash, &raw, &principal, &id, &credential, &idem)
	if e != nil {
		return out, rowError(e)
	}
	c, _ := canonical.NewReplacementCodec()
	out, e = c.DecodeReplacementRecord(raw)
	if e != nil || out.Ref != ref || wallet != string(ref.Wallet.WalletID) || anchor != out.Anchor.RequestID || generation != int64(out.Slot.Generation) || state != string(out.State) || version != int64(out.Version) || len(hash) != 32 || !bytes.Equal(hash, out.PlanHash[:]) || principal != string(out.Request.Proof.Principal()) || id != replacementPrincipal(out.Request.Proof, ref) || credential != int64(out.Request.Proof.Header().CredentialVersion) || idem != proofIdempotency(out.Request.Proof) {
		return model.Record{}, core.ErrStorageFailure
	}
	h, e := c.HashReplacement(out.Request.Body)
	if e != nil {
		return model.Record{}, e
	}
	action, e := model.PrepareAction(out.Request.Body.Kind, out.Request.Proof.Principal())
	if e != nil {
		return model.Record{}, e
	}
	if e = verifyReplacementProof(ctx, tx, out.Request.Proof, ref, h, action, out.Operation, out.CreatedAt, false, false); e != nil {
		return model.Record{}, e
	}
	op, e := readOperation(ctx, tx, out.Operation)
	initial, _ := json.Marshal(model.Receipt{Ref: ref, PlanHash: out.PlanHash, Version: 2, State: model.Prepared})
	if e != nil || !bytes.Equal(initial, op.Result) {
		return model.Record{}, core.ErrStorageFailure
	}
	if out.Confirmation != nil {
		cc, _ := canonical.NewEVMConfirmationCodec()
		body := evm.ConfirmBody{Ref: ref, Plan: out.Plan, NonceGeneration: out.Slot.Generation, JobVersion: 2, ValidUntil: out.ValidUntil}
		hash, e := cc.HashConfirmation(body)
		if e != nil {
			return model.Record{}, e
		}
		if e = verifyReplacementProof(ctx, tx, *out.Confirmation, ref, [32]byte(hash), model.ConfirmAction(out.Confirmation.Principal()), out.ConfirmationOperation, out.ConfirmedAt, false, false); e != nil {
			return model.Record{}, e
		}
		ph, e := replacementProofHash(*out.Confirmation)
		if e != nil || ph != out.ConfirmationHash {
			return model.Record{}, core.ErrStorageFailure
		}
		op, e := readOperation(ctx, tx, out.ConfirmationOperation)
		result, _ := json.Marshal(model.Receipt{Ref: ref, PlanHash: out.PlanHash, Version: 3, State: model.Confirmed})
		if e != nil || !bytes.Equal(op.Result, result) {
			return model.Record{}, core.ErrStorageFailure
		}
	}
	if out.Abort != nil {
		if e = verifyReplacementAbort(ctx, tx, out, false); e != nil {
			return model.Record{}, e
		}
	}
	return out, nil
}
func proofIdempotency(p model.Proof) string {
	if p.Agent != nil {
		return p.Agent.Message.Request.IdempotencyKey
	}
	return p.Owner.Message.Request.IdempotencyKey
}
func (r *replacementRepository) Get(ctx context.Context, ref job.JobRef) (out model.Record, err error) {
	err = r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if e := localReplacementWallet(ctx, tx, ref); e != nil {
			return e
		}
		var e error
		out, e = readReplacement(ctx, tx, ref)
		return e
	})
	if err != nil {
		return model.Record{}, err
	}
	return
}
func findReplacement(ctx context.Context, tx *sql.Tx, q model.PrepareRequest) (model.Record, error) {
	if q.Validate() != nil {
		return model.Record{}, core.ErrInvalidArgument
	}
	var id string
	h := q.Proof.Header()
	e := tx.QueryRowContext(ctx, "SELECT request_id FROM main.replacement_records WHERE instance_id=? AND wallet_id=? AND principal_type=? AND principal_id=? AND credential_version=? AND idempotency_key=?", q.Body.Source.Wallet.InstanceID, q.Body.Source.Wallet.WalletID, q.Proof.Principal(), replacementPrincipal(q.Proof, q.Body.Source), int64(h.CredentialVersion), proofIdempotency(q.Proof)).Scan(&id)
	if e != nil {
		return model.Record{}, rowError(e)
	}
	ref := q.Body.Source
	ref.RequestID = id
	r, e := readReplacement(ctx, tx, ref)
	if e != nil {
		return model.Record{}, e
	}
	c, _ := canonical.NewReplacementCodec()
	a, e := c.EncodeReplacement(r.Request.Body)
	if e != nil {
		return model.Record{}, e
	}
	b, e := c.EncodeReplacement(q.Body)
	if e != nil || !bytes.Equal(a, b) {
		return model.Record{}, core.ErrIdempotencyConflict
	}
	return r, nil
}
func (r *replacementRepository) Find(ctx context.Context, q model.PrepareRequest) (out model.Record, err error) {
	err = r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		var e error
		out, e = findReplacement(ctx, tx, q)
		return e
	})
	if err != nil {
		return model.Record{}, err
	}
	return
}
func readReplacementsForSlot(ctx context.Context, tx *sql.Tx, anchor evm.NonceLeaseRef, generation core.StateVersion) (out []model.Record, err error) {
	rows, e := tx.QueryContext(ctx, "SELECT request_id FROM main.replacement_records WHERE instance_id=? AND wallet_id=? AND anchor_request_id=? AND generation=? ORDER BY request_id LIMIT ?", anchor.Wallet.InstanceID, anchor.Wallet.WalletID, anchor.RequestID, int64(generation), model.HardMaxVariants+1)
	if e != nil {
		return nil, e
	}
	var ids []string
	for rows.Next() {
		var id string
		if e = rows.Scan(&id); e != nil {
			_ = rows.Close()
			return nil, e
		}
		ids = append(ids, id)
	}
	e = rows.Err()
	_ = rows.Close()
	if e != nil || len(ids) > model.HardMaxVariants {
		return nil, core.ErrStorageFailure
	}
	i, e := requireInstance(ctx, tx, anchor.Wallet.InstanceID)
	if e != nil {
		return nil, e
	}
	for _, id := range ids {
		r, e := readReplacement(ctx, tx, job.JobRef{Environment: i.Environment, Wallet: anchor.Wallet, RequestID: id})
		if e != nil {
			return nil, e
		}
		out = append(out, r)
	}
	return out, nil
}
func (r *replacementRepository) ForSlot(ctx context.Context, anchor evm.NonceLeaseRef, generation core.StateVersion) (out []model.Record, err error) {
	err = r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if anchor.Validate() != nil || generation == 0 {
			return core.ErrInvalidArgument
		}
		var e error
		out, e = readReplacementsForSlot(ctx, tx, anchor, generation)
		return e
	})
	if err != nil {
		return nil, err
	}
	return
}

type grantReceipt struct {
	Wallet core.WalletRef
	ID     string
	Hash   [32]byte
}

func readRepairGrant(ctx context.Context, tx *sql.Tx, w core.WalletRef, id string) (out model.GrantRecord, err error) {
	var body, proof, hash []byte
	var at string
	e := tx.QueryRowContext(ctx, "SELECT body,proof,grant_hash,operation_id,created_at FROM main.nonce_repair_grants WHERE instance_id=? AND wallet_id=? AND grant_id=?", w.InstanceID, w.WalletID, id).Scan(&body, &proof, &hash, &out.Operation.OperationID, &at)
	if e != nil {
		return out, rowError(e)
	}
	c, _ := canonical.NewReplacementCodec()
	out.Body, e = c.DecodeGrant(body)
	if e != nil {
		return model.GrantRecord{}, core.ErrStorageFailure
	}
	pc, _ := canonical.New()
	out.Proof, e = pc.DecodeSignedOwnerCommand(proof)
	if e != nil || len(hash) != 32 {
		return model.GrantRecord{}, core.ErrStorageFailure
	}
	copy(out.Hash[:], hash)
	out.CreatedAt, e = storedTime(at)
	if e != nil {
		return model.GrantRecord{}, e
	}
	out.Operation.Scope = core.OperationScope{InstanceID: w.InstanceID, WalletID: w.WalletID}
	h, e := c.HashGrant(out.Body)
	if e != nil || h != out.Hash || out.Body.Source.Wallet != w || out.Body.GrantID != id || out.Validate() != nil {
		return model.GrantRecord{}, core.ErrStorageFailure
	}
	if e = verifyReplacementProof(ctx, tx, model.Proof{Owner: &out.Proof}, out.Body.Source, h, identity.ActionNonceRepairGrant, out.Operation, out.CreatedAt, false, false); e != nil {
		return model.GrantRecord{}, e
	}
	op, e := readOperation(ctx, tx, out.Operation)
	receipt, _ := json.Marshal(grantReceipt{w, id, h})
	if e != nil || !bytes.Equal(op.Result, receipt) {
		return model.GrantRecord{}, core.ErrStorageFailure
	}
	return out, nil
}
func (r *replacementRepository) Grant(ctx context.Context, w core.WalletRef, id string) (out model.GrantRecord, err error) {
	err = r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if w.Validate() != nil || !core.ValidToken(id, core.MaxIdentifierBytes) {
			return core.ErrInvalidArgument
		}
		var e error
		out, e = readRepairGrant(ctx, tx, w, id)
		return e
	})
	if err != nil {
		return model.GrantRecord{}, err
	}
	return
}
func replacementOrigin(ctx context.Context, tx *sql.Tx, ref job.JobRef) (evm.TransactionPlan, evm.NonceLeaseRef, quota.Slot, error) {
	p, e := readPrepared(ctx, tx, ref)
	if e == nil {
		l, e := readNonceLease(ctx, tx, evm.NonceLeaseRef{Wallet: ref.Wallet, RequestID: ref.RequestID})
		if e != nil {
			return evm.TransactionPlan{}, evm.NonceLeaseRef{}, quota.Slot{}, e
		}
		n, _ := l.Nonce.Uint64()
		return p.Plan, l.Ref, quota.Slot{Account: l.Account, Nonce: n, Generation: l.Generation}, nil
	}
	if !errors.Is(e, core.ErrNotFound) {
		return evm.TransactionPlan{}, evm.NonceLeaseRef{}, quota.Slot{}, e
	}
	r, e := readReplacement(ctx, tx, ref)
	if e != nil {
		return evm.TransactionPlan{}, evm.NonceLeaseRef{}, quota.Slot{}, e
	}
	return r.Plan, r.Anchor, r.Slot, nil
}

func localReplacementWallet(ctx context.Context, tx *sql.Tx, ref job.JobRef) error {
	host, e := requireInstance(ctx, tx, ref.Wallet.InstanceID)
	if e != nil {
		return e
	}
	if host.NodeRole != core.RoleLocal || host.Environment != ref.Environment {
		return core.ErrScopeMismatch
	}
	_, e = readWallet(ctx, tx, ref.Wallet, host)
	return e
}
