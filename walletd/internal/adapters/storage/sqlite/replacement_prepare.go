//go:build linux || darwin

package sqlite

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	quota "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/replacement"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	"time"
)

func (r *replacementRepository) CreateGrant(ctx context.Context, g model.GrantRecord) error {
	return r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if g.Validate() != nil {
			return core.ErrInvalidArgument
		}
		c, _ := canonical.NewReplacementCodec()
		hash, e := c.HashGrant(g.Body)
		if e != nil || hash != g.Hash {
			return core.ErrInvalidArgument
		}
		host, e := requireInstance(ctx, tx, g.Body.Source.Wallet.InstanceID)
		if e != nil {
			return e
		}
		w, e := readWallet(ctx, tx, g.Body.Source.Wallet, host)
		if e != nil {
			return e
		}
		if w.Mode == core.WalletMPC2of2 && (g.Body.Kind != model.Cancel || g.Body.Agent == nil || host.NodeRole != core.RoleLocal) {
			return core.ErrAuthorizationDenied
		}
		if e = verifyReplacementProof(ctx, tx, model.Proof{Owner: &g.Proof}, g.Body.Source, hash, identity.ActionNonceRepairGrant, g.Operation, g.CreatedAt, true, true); e != nil {
			return e
		}
		old, e := readRepairGrant(ctx, tx, g.Body.Source.Wallet, g.Body.GrantID)
		if e == nil {
			if old.Hash != hash {
				return core.ErrIdempotencyConflict
			}
			return nil
		}
		if !errors.Is(e, core.ErrNotFound) {
			return e
		}
		if time.UnixMilli(int64(g.Body.ExpiresAt)).Sub(g.CreatedAt) > 30*time.Minute {
			return core.ErrInvalidArgument
		}
		plan, anchor, slot, e := replacementOrigin(ctx, tx, g.Body.Source)
		if e != nil {
			return e
		}
		pc, _ := canonical.NewEVMPlanCodec()
		ph, e := pc.HashPlan(plan)
		if e != nil || ph != g.Body.SourcePlanHash || slot.Generation != g.Body.Generation {
			return core.ErrScopeMismatch
		}
		nonce, _ := evm.NewNonce(slot.Nonce)
		physical, e := readNonceSlot(ctx, tx, slot.Account, nonce)
		if e != nil {
			return e
		}
		if physical.Lease != anchor || physical.Generation != slot.Generation || g.Body.Source.RequestID != anchor.RequestID {
			return core.ErrVersionConflict
		}
		if g.Body.Kind == model.Cancel && g.Body.Agent != nil {
			original, e := readTransactionJob(ctx, tx, g.Body.Source)
			source := &original.Agent
			if errors.Is(e, core.ErrNotFound) {
				r, x := readReplacement(ctx, tx, g.Body.Source)
				if x != nil {
					return x
				}
				source, e = variantAgentBinding(ctx, tx, r)
			}
			if e != nil {
				return e
			}
			binding := *g.Body.Agent
			if source == nil || *source != binding {
				return core.ErrScopeMismatch
			}
			active, e := replacementAgent(ctx, tx, binding.Credential, true)
			if e != nil {
				return e
			}
			if active.Status != identity.CredentialActive || active.Key.KeyID != binding.KeyID || active.BindingVersion != binding.BindingVersion {
				return core.ErrAuthorizationDenied
			}
		}
		if g.Body.Kind == model.Fill {
			if physical.State != evm.NonceReusable {
				return core.ErrInvalidTransition
			}
		} else {
			if physical.State != evm.NonceReserved {
				return core.ErrInvalidTransition
			}
			if e = originHasExposure(ctx, tx, g.Body.Source); e != nil {
				return e
			}
		}
		raw, e := c.EncodeGrant(g.Body)
		if e != nil {
			return e
		}
		pc2, _ := canonical.New()
		wire, e := pc2.EncodeSignedOwnerCommand(g.Proof)
		if e != nil {
			return e
		}
		_, e = tx.ExecContext(ctx, "INSERT INTO main.nonce_repair_grants(instance_id,wallet_id,grant_id,body,proof,grant_hash,operation_id,created_at) VALUES(?,?,?,?,?,?,?,?)", g.Body.Source.Wallet.InstanceID, g.Body.Source.Wallet.WalletID, g.Body.GrantID, raw, wire, g.Hash[:], g.Operation.OperationID, g.CreatedAt.UTC().Format(businessTimeLayout))
		if e != nil {
			return core.ErrStorageFailure
		}
		return nil
	})
}
func originHasExposure(ctx context.Context, tx *sql.Tx, ref job.JobRef) error {
	host, e := requireInstance(ctx, tx, ref.Wallet.InstanceID)
	if e != nil {
		return e
	}
	w, e := readWallet(ctx, tx, ref.Wallet, host)
	if e != nil {
		return e
	}
	if w.Mode == core.WalletMPC2of2 && host.NodeRole == core.RoleLocal {
		witness, e := readPeerRecord(ctx, tx, ref.Wallet.InstanceID, peering.ExposureMirror, ref.RequestID)
		if e != nil {
			return e
		}
		if witness.Body.ID != ref.RequestID {
			return core.ErrScopeMismatch
		}
		return nil
	}
	g, e := readGateRecord(ctx, tx, ref)
	if e == nil {
		entry, e := readQuotaEntry(ctx, tx, ref)
		if e != nil {
			return e
		}
		if entry.State != quota.Exposed || g.Exposure.Receipt.Request.Ref != ref {
			return core.ErrInvalidTransition
		}
		return nil
	}
	if !errors.Is(e, core.ErrNotFound) {
		return e
	}
	r, e := readReplacement(ctx, tx, ref)
	if e != nil {
		return e
	}
	if r.State != model.Exposed {
		return core.ErrInvalidTransition
	}
	_, e = readReplacementCertificate(ctx, tx, ref, "EXPOSURE")
	return e
}
func replacementAuthority(ctx context.Context, tx *sql.Tx, r model.Record, now time.Time, preparing bool) error {
	if r.Validate() != nil || !core.ValidTime(now) || now.Before(r.CreatedAt) || !now.Before(r.ValidUntil) {
		return core.ErrInvalidTransition
	}
	hash, e := func() ([32]byte, error) {
		c, _ := canonical.NewReplacementCodec()
		return c.HashReplacement(r.Request.Body)
	}()
	if e != nil {
		return e
	}
	action, e := model.PrepareAction(r.Request.Body.Kind, r.Request.Proof.Principal())
	if e != nil {
		return e
	}
	if e = verifyReplacementProof(ctx, tx, r.Request.Proof, r.Ref, hash, action, r.Operation, r.CreatedAt, true, preparing); e != nil {
		return e
	}
	i, e := requireInstance(ctx, tx, r.Ref.Wallet.InstanceID)
	if e != nil {
		return e
	}
	w, e := readWallet(ctx, tx, r.Ref.Wallet, i)
	if e != nil {
		return e
	}
	if w.State != core.WalletActive && !(r.Request.Proof.Principal() == identity.PrincipalOwner && !r.Request.Body.Kind.UsesWalletPolicy() && w.State == core.WalletLocked) {
		return core.ErrAuthorizationDenied
	}
	if r.Confirmation != nil {
		cc, _ := canonical.NewEVMConfirmationCodec()
		h, e := cc.HashConfirmation(evm.ConfirmBody{Ref: r.Ref, Plan: r.Plan, NonceGeneration: r.Slot.Generation, JobVersion: 2, ValidUntil: r.ValidUntil})
		if e != nil {
			return e
		}
		if e = verifyReplacementProof(ctx, tx, *r.Confirmation, r.Ref, [32]byte(h), model.ConfirmAction(r.Confirmation.Principal()), r.ConfirmationOperation, r.ConfirmedAt, true, false); e != nil {
			return e
		}
	}
	if !r.Request.Body.Kind.UsesWalletPolicy() {
		g, e := readRepairGrant(ctx, tx, r.Ref.Wallet, r.Request.Body.GrantID)
		if e != nil {
			return e
		}
		if g.Hash != r.Request.Body.GrantHash || g.Body.Kind != r.Request.Body.Kind || g.Body.Source != r.Request.Body.Source || g.Body.SourcePlanHash != r.Request.Body.SourcePlanHash || g.Body.Generation != r.Request.Body.Generation || now.UnixMilli() >= int64(g.Body.ExpiresAt) || r.ValidUntil.UnixMilli() > int64(g.Body.ExpiresAt) {
			return core.ErrAuthorizationDenied
		}
		owner, e := activeOwner(ctx, tx, r.Ref.Wallet.InstanceID)
		if e != nil || core.StateVersion(owner.Ref.CredentialVersion) != g.Proof.Message.Header.CredentialVersion {
			return core.ErrAuthorizationDenied
		}
		if g.Body.Agent == nil {
			if r.Request.Proof.Owner == nil || r.Request.Proof.Header().CredentialVersion != g.Proof.Message.Header.CredentialVersion {
				return core.ErrAuthorizationDenied
			}
		} else {
			p := r.Request.Proof
			if p.Agent == nil || p.Agent.Message.AgentID != g.Body.Agent.Credential.AgentID || p.Header().CredentialVersion != core.StateVersion(g.Body.Agent.Credential.CredentialVersion) || p.Header().KeyID != g.Body.Agent.KeyID {
				return core.ErrAuthorizationDenied
			}
			a, e := replacementAgent(ctx, tx, g.Body.Agent.Credential, true)
			if e != nil || a.BindingVersion != g.Body.Agent.BindingVersion {
				return core.ErrAuthorizationDenied
			}
		}
		fees := r.Plan.Parameters()
		gas, _ := fees.GasLimit.Uint64()
		cap, _ := g.Body.Fees.MaxGasLimit.Uint64()
		if gas > cap || quota.Compare(fees.MaxFeePerGas, g.Body.Fees.MaxFeePerGas) > 0 || quota.Compare(fees.MaxPriorityFeePerGas, g.Body.Fees.MaxPriorityFeePerGas) > 0 {
			return core.ErrAuthorizationDenied
		}
	}
	source, anchor, sourceSlot, e := replacementOrigin(ctx, tx, r.Request.Body.Source)
	if e != nil {
		return e
	}
	pc, _ := canonical.NewEVMPlanCodec()
	sourceHash, e := pc.HashPlan(source)
	if e != nil || sourceHash != r.Request.Body.SourcePlanHash || sourceSlot.Generation != r.Request.Body.Generation || sourceSlot.Account != r.Slot.Account || sourceSlot.Nonce != r.Slot.Nonce {
		return core.ErrScopeMismatch
	}
	if e = model.VerifyPlan(source, r.Plan, r.Request.Body.Kind); e != nil {
		return e
	}
	nonce, _ := evm.NewNonce(r.Slot.Nonce)
	slot, e := readNonceSlot(ctx, tx, r.Slot.Account, nonce)
	if e != nil {
		return e
	}
	if preparing && r.OwnsSlot {
		if r.Anchor.RequestID != r.Ref.RequestID || slot.State != evm.NonceReusable || slot.Lease != anchor || slot.Generation+1 != r.Slot.Generation {
			return core.ErrVersionConflict
		}
	} else if slot.State != evm.NonceReserved || slot.Lease != r.Anchor || slot.Generation != r.Slot.Generation {
		return core.ErrVersionConflict
	}
	if r.Request.Body.Kind.UsesWalletPolicy() || r.Request.Body.Kind == model.Cancel {
		if e = originHasExposure(ctx, tx, r.Request.Body.Source); e != nil {
			return e
		}
		if r.Request.Body.Kind == model.CancelOwn {
			source := r.Request.Body.Source
			source.RequestID = r.Anchor.RequestID
			root, e := readTransactionJob(ctx, tx, source)
			if e != nil {
				return e
			}
			active, e := replacementAgent(ctx, tx, root.Agent.Credential, true)
			if e != nil {
				return e
			}
			h := r.Request.Proof.Header()
			if active.Status != identity.CredentialActive || active.BindingVersion != root.Agent.BindingVersion || root.Agent.KeyID != h.KeyID || root.Agent.Credential.AgentID != r.Request.Proof.Agent.Message.AgentID || core.StateVersion(root.Agent.Credential.CredentialVersion) != h.CredentialVersion {
				return core.ErrScopeMismatch
			}
		}
		if r.Request.Body.Kind.UsesWalletPolicy() {
			parent, e := readTransactionJob(ctx, tx, r.Request.Body.Source)
			if errors.Is(e, core.ErrNotFound) {
				v, x := readReplacement(ctx, tx, r.Request.Body.Source)
				if x != nil {
					return x
				}
				if v.Request.Proof.Agent == nil || v.Request.Proof.Agent.Message.AgentID != r.Request.Proof.Agent.Message.AgentID || v.Request.Proof.Header().KeyID != r.Request.Proof.Header().KeyID {
					return core.ErrScopeMismatch
				}
			} else if e != nil {
				return e
			} else if parent.Agent.Credential.AgentID != r.Request.Proof.Agent.Message.AgentID || parent.Agent.KeyID != r.Request.Proof.Header().KeyID {
				return core.ErrScopeMismatch
			}
		}
	}
	return nil
}
func insertReplacement(ctx context.Context, tx *sql.Tx, r model.Record) error {
	c, _ := canonical.NewReplacementCodec()
	raw, e := c.EncodeReplacementRecord(r)
	if e != nil {
		return e
	}
	h := r.Request.Proof.Header()
	_, e = tx.ExecContext(ctx, "INSERT INTO main.replacement_records(instance_id,request_id,wallet_id,principal_type,principal_id,credential_version,idempotency_key,anchor_request_id,generation,state,version,plan_hash,encoded) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)", r.Ref.Wallet.InstanceID, r.Ref.RequestID, r.Ref.Wallet.WalletID, r.Request.Proof.Principal(), replacementPrincipal(r.Request.Proof, r.Ref), int64(h.CredentialVersion), proofIdempotency(r.Request.Proof), r.Anchor.RequestID, int64(r.Slot.Generation), r.State, int64(r.Version), r.PlanHash[:], raw)
	if e != nil {
		return core.ErrStorageFailure
	}
	return nil
}
func updateReplacement(ctx context.Context, tx *sql.Tx, old, next model.Record) error {
	if next.Validate() != nil || next.Version != old.Version+1 || next.UpdatedAt.Before(old.UpdatedAt) {
		return core.ErrInvalidTransition
	}
	c, _ := canonical.NewReplacementCodec()
	raw, e := c.EncodeReplacementRecord(next)
	if e != nil {
		return e
	}
	result, e := tx.ExecContext(ctx, "UPDATE main.replacement_records SET state=?,version=?,encoded=? WHERE instance_id=? AND request_id=? AND state=? AND version=?", next.State, int64(next.Version), raw, old.Ref.Wallet.InstanceID, old.Ref.RequestID, old.State, int64(old.Version))
	if e != nil || exactlyOne(result) != nil {
		return core.ErrStorageFailure
	}
	return nil
}
func (r *replacementRepository) Prepare(ctx context.Context, next model.Record, allocation *model.Allocation) error {
	return r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if next.Validate() != nil || next.State != model.Prepared || next.Version != 2 || allocation == nil || !core.ValidTime(allocation.ObservedAt) || next.CreatedAt.Before(allocation.ObservedAt) || next.CreatedAt.Sub(allocation.ObservedAt) > 30*time.Second {
			return core.ErrInvalidArgument
		}
		if _, e := readTransactionJob(ctx, tx, next.Ref); !errors.Is(e, core.ErrNotFound) {
			if e == nil {
				return core.ErrAlreadyExists
			}
			return e
		}
		if _, e := readReplacement(ctx, tx, next.Ref); !errors.Is(e, core.ErrNotFound) {
			if e == nil {
				return core.ErrAlreadyExists
			}
			return e
		}
		if _, e := findReplacement(ctx, tx, next.Request); !errors.Is(e, core.ErrNotFound) {
			if e == nil {
				return core.ErrAlreadyExists
			}
			return e
		}
		if e := replacementAuthority(ctx, tx, next, next.CreatedAt, true); e != nil {
			return e
		}
		a := allocation.Observation
		if a.At.Hash == [32]byte{} || a.Balance.Validate() != nil || a.PendingNonce < a.ConfirmedNonce || a.ConfirmedNonce > next.Slot.Nonce || next.OwnsSlot && a.PendingNonce > next.Slot.Nonce {
			return core.ErrVersionConflict
		}
		cursor, e := readNonceCursor(ctx, tx, next.Slot.Account)
		if e != nil {
			return e
		}
		if cursor != allocation.Expected {
			return core.ErrVersionConflict
		}
		group, e := readReplacementsForSlot(ctx, tx, next.Anchor, next.Slot.Generation)
		if e != nil {
			return e
		}
		base := 0
		if !next.OwnsSlot {
			var root int
			if e = tx.QueryRowContext(ctx, "SELECT count(*) FROM main.replacement_records WHERE instance_id=? AND request_id=?", next.Ref.Wallet.InstanceID, next.Anchor.RequestID).Scan(&root); e != nil {
				return e
			}
			if root == 0 {
				base = 1
			}
		}
		if len(group)+base+1 > model.HardMaxVariants {
			return core.ErrInvalidTransition
		}
		for _, v := range group {
			if v.State != model.Aborted && !model.FeeBumped(v.Plan.Parameters().MaxFeePerGas, next.Plan.Parameters().MaxFeePerGas) || v.State != model.Aborted && !model.FeeBumped(v.Plan.Parameters().MaxPriorityFeePerGas, next.Plan.Parameters().MaxPriorityFeePerGas) {
				return core.ErrInvalidArgument
			}
		}
		if next.OwnsSlot {
			if e = claimRepairHole(ctx, tx, next, *allocation); e != nil {
				return e
			}
		}
		if e = insertReplacement(ctx, tx, next); e != nil {
			return core.ErrStorageFailure
		}
		return nil
	})
}
func claimRepairHole(ctx context.Context, tx *sql.Tx, r model.Record, a model.Allocation) error {
	n, _ := evm.NewNonce(r.Slot.Nonce)
	slot, e := readNonceSlot(ctx, tx, r.Slot.Account, n)
	if e != nil {
		return e
	}
	if slot.State != evm.NonceReusable || slot.Generation+1 != r.Slot.Generation || uint64(slot.Version) >= core.MaxVersion || uint64(a.Expected.Version) >= core.MaxVersion {
		return core.ErrVersionConflict
	}
	normalized, _ := r.Slot.Account.Address.Hex()
	var minimum []byte
	e = tx.QueryRowContext(ctx, "SELECT nonce FROM main.nonce_slots WHERE instance_id=? AND chain_namespace=? AND chain_id=? AND normalized_address=? AND state='REUSABLE' AND nonce>=? ORDER BY nonce LIMIT 1", r.Slot.Account.InstanceID, r.Slot.Account.Chain.Namespace, r.Slot.Account.Chain.Reference, normalized, nonceInteger(a.Observation.ConfirmedNonce)).Scan(&minimum)
	if e != nil || !bytes.Equal(minimum, nonceInteger(r.Slot.Nonce)) {
		return core.ErrVersionConflict
	}
	owner, e := nonceOwner(ctx, tx, r.Slot.Account, false)
	if e != nil {
		return e
	}
	l := a.Lease
	if l.Validate() != nil || l.Ref != (evm.NonceLeaseRef{Wallet: r.Ref.Wallet, RequestID: r.Ref.RequestID}) || l.Account != r.Slot.Account || l.Nonce != n || l.Generation != r.Slot.Generation || l.AddressID != owner.Ref.AddressID || l.ObservedBlock != a.Observation.At || l.ConfirmedNonce != a.Observation.ConfirmedNonce || l.PendingNonce != a.Observation.PendingNonce {
		return core.ErrInvalidArgument
	}
	result, e := tx.ExecContext(ctx, "UPDATE main.nonce_accounts_v2 SET version=version+1,allocation_count=allocation_count+1 WHERE instance_id=? AND chain_namespace=? AND chain_id=? AND normalized_address=? AND version=?", l.Account.InstanceID, l.Account.Chain.Namespace, l.Account.Chain.Reference, normalized, int64(a.Expected.Version))
	if e != nil || exactlyOne(result) != nil {
		return core.ErrStorageFailure
	}
	result, e = tx.ExecContext(ctx, "UPDATE main.nonce_slots SET request_id=?,generation=?,version=version+1,state='RESERVED' WHERE instance_id=? AND chain_namespace=? AND chain_id=? AND normalized_address=? AND nonce=? AND request_id=? AND generation=? AND version=? AND state='REUSABLE'", l.Ref.RequestID, int64(l.Generation), l.Account.InstanceID, l.Account.Chain.Namespace, l.Account.Chain.Reference, normalized, nonceInteger(r.Slot.Nonce), slot.Lease.RequestID, int64(slot.Generation), int64(slot.Version))
	if e != nil || exactlyOne(result) != nil {
		return core.ErrStorageFailure
	}
	_, e = tx.ExecContext(ctx, "INSERT INTO main.nonce_allocations("+nonceColumns+",generation) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", l.Account.InstanceID, l.Ref.RequestID, l.Ref.Wallet.WalletID, l.AddressID, l.Account.Chain.Namespace, l.Account.Chain.Reference, normalized, l.Account.Environment, l.PlanVersion, l.RequestHash[:], nonceInteger(r.Slot.Nonce), l.State, int64(l.Version), nonceInteger(l.ObservedBlock.Number), l.ObservedBlock.Hash[:], nonceInteger(l.ConfirmedNonce), nonceInteger(l.PendingNonce), l.ObservedAt.UTC().Format(businessTimeLayout), l.CreatedAt.UTC().Format(businessTimeLayout), int64(l.Generation))
	if e != nil {
		return core.ErrStorageFailure
	}
	return nil
}
func (r *replacementRepository) Confirm(ctx context.Context, q model.ConfirmRequest, op core.OperationRef, now time.Time) (out model.Record, err error) {
	err = r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if q.Validate() != nil {
			return core.ErrInvalidArgument
		}
		current, e := readReplacement(ctx, tx, q.Body.Ref)
		if e != nil {
			return e
		}
		cc, _ := canonical.NewEVMConfirmationCodec()
		body := evm.ConfirmBody{Ref: current.Ref, Plan: current.Plan, NonceGeneration: current.Slot.Generation, JobVersion: 2, ValidUntil: current.ValidUntil}
		a, e := cc.EncodeConfirmation(body)
		if e != nil {
			return e
		}
		b, e := cc.EncodeConfirmation(q.Body)
		if e != nil || !bytes.Equal(a, b) || q.Proof.Principal() != current.Request.Proof.Principal() {
			return core.ErrScopeMismatch
		}
		hash, e := cc.HashConfirmation(body)
		if e != nil {
			return e
		}
		if e = verifyReplacementProof(ctx, tx, q.Proof, current.Ref, [32]byte(hash), model.ConfirmAction(q.Proof.Principal()), op, now, true, true); e != nil {
			return e
		}
		if e = replacementAuthority(ctx, tx, current, now, false); e != nil {
			return e
		}
		if current.State == model.Aborted || current.State == model.Settled {
			return core.ErrInvalidTransition
		}
		if current.Confirmation != nil {
			out = current
			return nil
		}
		if current.State != model.Prepared {
			return core.ErrInvalidTransition
		}
		proof := q.Proof.Clone()
		current.Confirmation = &proof
		current.ConfirmationHash, e = replacementProofHash(proof)
		if e != nil {
			return e
		}
		current.ConfirmationOperation = op
		current.ConfirmedAt = now
		current.State = model.Confirmed
		current.Version++
		current.UpdatedAt = now
		old := current
		old.Version = 2
		old.State = model.Prepared
		if e = updateReplacement(ctx, tx, old, current); e != nil {
			return e
		}
		out = current
		return nil
	})
	if err != nil {
		return model.Record{}, err
	}
	return
}
