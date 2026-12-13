//go:build linux || darwin

package sqlite

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	audit "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/audit"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	quota "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/replacement"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
)

func replacementEvent(ref job.JobRef, stage string) string {
	if stage == "AUTHORIZATION" {
		return quota.EventID(ref, "variant-auth")
	}
	return quota.EventID(ref, "variant-gate")
}
func readReplacementCertificate(ctx context.Context, tx *sql.Tx, ref job.JobRef, stage string) (out model.Certificate, err error) {
	var event string
	var hash, raw []byte
	e := tx.QueryRowContext(ctx, "SELECT event_id,receipt_hash,encoded FROM main.replacement_certificates WHERE instance_id=? AND request_id=? AND stage=?", ref.Wallet.InstanceID, ref.RequestID, stage).Scan(&event, &hash, &raw)
	if e != nil {
		return out, rowError(e)
	}
	c, _ := canonical.NewReplacementCodec()
	out, e = c.DecodeCertificate(raw)
	if e != nil || out.Body.Ref != ref || out.Body.Stage != stage || event != replacementEvent(ref, stage) || len(hash) != 32 {
		return model.Certificate{}, core.ErrStorageFailure
	}
	h, e := c.HashCertificate(out)
	if e != nil || !bytes.Equal(hash, h[:]) {
		return model.Certificate{}, core.ErrStorageFailure
	}
	r, e := readReplacement(ctx, tx, ref)
	if e != nil || r.PlanHash != out.Body.Reservation.Plan.Hash || r.ConfirmationHash != out.Body.Reservation.ProofHash || r.Slot != out.Body.Reservation.Slot || r.Anchor != out.Body.Anchor || r.Request.Body.Kind != out.Body.Kind || r.Request.Proof.Principal() != out.Body.Principal {
		return model.Certificate{}, core.ErrStorageFailure
	}
	entry, e := readQuotaEntry(ctx, tx, ref)
	if e != nil || !quota.SameReservation(entry, out.Body.Reservation) {
		return model.Certificate{}, core.ErrStorageFailure
	}
	kind := audit.Authorized
	if stage == "EXPOSURE" {
		kind = audit.ExposureLocked
		if entry.State != quota.Exposed && entry.State != quota.Settled || r.State != model.Exposed && r.State != model.Settled {
			return model.Certificate{}, core.ErrStorageFailure
		}
	}
	bodyHash, e := c.HashCertificateBody(out.Body)
	if e != nil {
		return model.Certificate{}, e
	}
	chain := out.Device.Record.Chain
	j, e := readJournal(ctx, tx, chain, event)
	if e != nil || j != out.Device || j.Record.Fact.Kind != kind || j.Record.Fact.StateHash != bodyHash {
		return model.Certificate{}, core.ErrStorageFailure
	}
	return out, nil
}
func (r *replacementRepository) Certificate(ctx context.Context, ref job.JobRef, stage string) (out model.Certificate, err error) {
	err = r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if stage != "AUTHORIZATION" && stage != "EXPOSURE" {
			return core.ErrInvalidArgument
		}
		if e := quotaAuthority(ctx, tx, quota.ScopeOf(ref)); e != nil {
			return e
		}
		var e error
		out, e = readReplacementCertificate(ctx, tx, ref, stage)
		return e
	})
	if err != nil {
		return model.Certificate{}, err
	}
	return
}
func verifyQuotaEntryBinding(ctx context.Context, tx *sql.Tx, e quota.Entry) error {
	if e.Plan.Binding.BackendID == wallet.MPCBackendID {
		return verifyMPCQuota(ctx, tx, e)
	}
	if e.Source == "" {
		_, err := readAuthorization(ctx, tx, e.Ref, true)
		return err
	}
	if _, err := readReplacementCertificate(ctx, tx, e.Ref, "AUTHORIZATION"); err != nil {
		return err
	}
	if e.State == quota.Exposed || e.State == quota.Settled {
		if _, err := readReplacementCertificate(ctx, tx, e.Ref, "EXPOSURE"); err != nil {
			return err
		}
	}
	if handled, x := readFinalityResolution(ctx, tx, e); x != nil {
		return x
	} else if handled {
		return nil
	}
	if e.State == quota.Released {
		r, err := readReplacement(ctx, tx, e.Ref)
		if err != nil || r.State != model.Aborted {
			return core.ErrStorageFailure
		}
		if err = verifyReplacementAbort(ctx, tx, r, false); err != nil {
			return err
		}
	}
	if e.State == quota.Settled {
		return verifyReplacementSettlement(ctx, tx, e)
	}
	return nil
}
func (r *quotaRepository) Verify(ctx context.Context, ref job.JobRef) error {
	return r.scope.read(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if err := quotaAuthority(ctx, tx, quota.ScopeOf(ref)); err != nil {
			return err
		}
		entry, err := readQuotaEntry(ctx, tx, ref)
		if err != nil {
			return err
		}
		return verifyQuotaEntryBinding(ctx, tx, entry)
	})
}
func saveReplacementCertificate(ctx context.Context, tx *sql.Tx, c model.Certificate) error {
	codec, _ := canonical.NewReplacementCodec()
	raw, e := codec.EncodeCertificate(c)
	if e != nil {
		return e
	}
	hash, e := codec.HashCertificate(c)
	if e != nil {
		return e
	}
	var attempt any
	if c.Body.Stage == "EXPOSURE" {
		attempt = c.Body.AttemptID
	}
	_, e = tx.ExecContext(ctx, "INSERT INTO main.replacement_certificates(instance_id,request_id,stage,event_id,receipt_hash,encoded,attempt_id) VALUES(?,?,?,?,?,?,?)", c.Body.Ref.Wallet.InstanceID, c.Body.Ref.RequestID, c.Body.Stage, replacementEvent(c.Body.Ref, c.Body.Stage), hash[:], raw, attempt)
	if e != nil {
		return core.ErrStorageFailure
	}
	return nil
}
func checkReplacementCertificate(ctx context.Context, tx *sql.Tx, c model.Certificate, expected quota.Head, r model.Record) error {
	if c.Validate() != nil || expected.Validate() != nil || c.Body.Ref != r.Ref || c.Body.Kind != r.Request.Body.Kind || c.Body.Principal != r.Request.Proof.Principal() || c.Body.Reservation.Plan.Hash != r.PlanHash || c.Body.Reservation.ProofHash != r.ConfirmationHash || c.Body.Reservation.Slot != r.Slot || c.Body.Anchor != r.Anchor || c.Body.Sequence != expected.Version+1 || expected.Scope != quota.ScopeOf(r.Ref) || c.Body.Reservation.ValidUntil.After(r.ValidUntil) {
		return core.ErrInvalidArgument
	}
	codec, _ := canonical.NewReplacementCodec()
	hash, e := codec.HashCertificateBody(c.Body)
	if e != nil {
		return e
	}
	kind := audit.Authorized
	if c.Body.Stage == "EXPOSURE" {
		kind = audit.ExposureLocked
	}
	actual, e := readJournal(ctx, tx, c.Device.Record.Chain, replacementEvent(r.Ref, c.Body.Stage))
	if e != nil || actual != c.Device || actual.Record.Fact.Kind != kind || actual.Record.Fact.StateHash != hash {
		return core.ErrStorageFailure
	}
	owner, e := activeOwner(ctx, tx, r.Ref.Wallet.InstanceID)
	if e != nil || c.Body.OwnerVersion != core.StateVersion(owner.Ref.CredentialVersion) {
		return core.ErrAuthorizationDenied
	}
	i, e := requireInstance(ctx, tx, r.Ref.Wallet.InstanceID)
	if e != nil {
		return e
	}
	w, e := readWallet(ctx, tx, r.Ref.Wallet, i)
	if e != nil || w.Mode != core.WalletLocalHD || w.Version != c.Body.WalletVersion {
		return core.ErrVersionConflict
	}
	if r.Request.Proof.Agent != nil {
		a, e := getAgent(ctx, tx, identity.AgentCredentialRef{Wallet: r.Ref.Wallet, AgentID: r.Request.Proof.Agent.Message.AgentID, CredentialVersion: identity.CredentialVersion(r.Request.Proof.Header().CredentialVersion)})
		if e != nil || a.Version != c.Body.AgentVersion {
			return core.ErrVersionConflict
		}
	}
	snapshot, e := readQuotaSnapshot(ctx, tx, expected.Scope)
	if e != nil {
		return e
	}
	if !sameQuotaHead(snapshot.Head, expected) {
		return core.ErrVersionConflict
	}
	for _, v := range snapshot.Entries {
		if e = verifyQuotaEntryBinding(ctx, tx, v); e != nil {
			return e
		}
	}
	entry := c.Body.Reservation
	exclude := c.Body.Stage == "EXPOSURE"
	params := r.Plan.Parameters()
	if e != nil || entry.EVM.FeeContract != params.FeeContract || entry.EVM.NativeValue != r.Plan.Value() || entry.EVM.Operation != r.Plan.OperationKind() || entry.EVM.Accounting != r.Plan.AccountingMode() {
		return core.ErrSigningInputMismatch
	}
	if r.Request.Body.Kind.UsesWalletPolicy() {
		if entry.Source != quota.SourceVariant {
			return core.ErrScopeMismatch
		}
		p, e := readCurrentPolicy(ctx, tx, r.Ref.Wallet)
		if e != nil {
			return e
		}
		f := p.Signed.Manifest.Fields()
		if p.Hash != entry.PolicyHash || f.PolicyVersion != entry.PolicyVersion || c.Body.CreatedAt.UnixMilli() >= int64(f.ExpiresAt) {
			return core.ErrAuthorizationDenied
		}
		mc, _ := canonical.NewPolicyManifestCodec()
		rh, e := mc.HashRules(f.Rules)
		if e != nil || rh != c.Body.RulesHash {
			return core.ErrStorageFailure
		}
		var usage evm.PolicyUsage
		var maxVariants uint64
		for _, rule := range f.Rules.EVM {
			if rule.Selection == r.Plan.Header().Binding.Selection {
				result, e := r.Request.Body.Kind.EvaluateWalletPolicy(rule, r.Plan)
				if e != nil || result.Reason != evm.RulesPassed {
					return core.ErrAuthorizationDenied
				}
				usage = result.Usage
				maxVariants = rule.MaxVariantsPerNonce
			}
		}
		if !quota.SameUsage(usage, entry.EVM) {
			return core.ErrSigningInputMismatch
		}
		group, e := readReplacementsForSlot(ctx, tx, r.Anchor, r.Slot.Generation)
		if e != nil {
			return e
		}
		if uint64(len(group))+1 > maxVariants {
			return quota.Insufficient
		}
		if _, e = quota.Assess(f.Rules, snapshot, entry, c.Body.CreatedAt, exclude); e != nil {
			return e
		}
	} else {
		source := quota.SourceRepairAgent
		if r.Request.Proof.Owner != nil {
			source = quota.SourceRepairOwner
		}
		if entry.Source != source || entry.GrantHash == nil || *entry.GrantHash != r.Request.Body.GrantHash || c.Body.GrantHash != r.Request.Body.GrantHash {
			return core.ErrScopeMismatch
		}
		g, e := readRepairGrant(ctx, tx, r.Ref.Wallet, r.Request.Body.GrantID)
		if e != nil {
			return e
		}
		gas, err := g.Body.FeeReservation(r.Plan, params.Quote)
		if err != nil || entry.EVM.MaximumGasCost != gas || entry.EVM.NativeMetadata != g.Body.NativeMetadata {
			return core.ErrScopeMismatch
		}
		if e = model.CheckRepairBudget(g.Body, snapshot, entry, exclude); e != nil {
			return e
		}
	}
	return nil
}
func (r *replacementRepository) Authorize(ctx context.Context, expected quota.Head, c model.Certificate) error {
	return r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if err := r.scope.checkSigning(core.RoleLocal); err != nil {
			return err
		}
		current, e := readReplacement(ctx, tx, c.Body.Ref)
		if e != nil {
			return e
		}
		if current.State != model.Confirmed || c.Body.Stage != "AUTHORIZATION" {
			return core.ErrInvalidTransition
		}
		if e = replacementAuthority(ctx, tx, current, c.Body.CreatedAt, false); e != nil {
			return e
		}
		if e = checkReplacementCertificate(ctx, tx, c, expected, current); e != nil {
			return e
		}
		if _, e = readQuotaEntry(ctx, tx, current.Ref); !errors.Is(e, core.ErrNotFound) {
			if e == nil {
				return core.ErrAlreadyExists
			}
			return e
		}
		raw, e := json.Marshal(c.Body.Reservation)
		if e != nil {
			return e
		}
		next := current
		next.State = model.Authorized
		next.Version++
		next.UpdatedAt = c.Body.CreatedAt
		if e = writeQuotaHead(ctx, tx, expected, c.Body.CreatedAt, true); e != nil {
			return e
		}
		_, e = tx.ExecContext(ctx, "INSERT INTO main.quota_variant_entries(instance_id,request_id,wallet_id,reservation_id,state,version,encoded) VALUES(?,?,?,?,?,?,?)", current.Ref.Wallet.InstanceID, current.Ref.RequestID, current.Ref.Wallet.WalletID, c.Body.Reservation.ID, quota.Reserved, 1, raw)
		if e != nil {
			return core.ErrStorageFailure
		}
		if e = updateReplacement(ctx, tx, current, next); e != nil {
			return core.ErrStorageFailure
		}
		if e = saveReplacementCertificate(ctx, tx, c); e != nil {
			return core.ErrStorageFailure
		}
		return nil
	})
}
func (r *replacementRepository) Lock(ctx context.Context, expected quota.Head, c model.Certificate) error {
	return r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if err := r.scope.checkSigning(core.RoleLocal); err != nil {
			return err
		}
		current, e := readReplacement(ctx, tx, c.Body.Ref)
		if e != nil {
			return e
		}
		if current.State != model.Authorized || c.Body.Stage != "EXPOSURE" {
			return core.ErrInvalidTransition
		}
		if e = replacementAuthority(ctx, tx, current, c.Body.CreatedAt, false); e != nil {
			return e
		}
		auth, e := readReplacementCertificate(ctx, tx, current.Ref, "AUTHORIZATION")
		if e != nil {
			return e
		}
		codec, _ := canonical.NewReplacementCodec()
		hash, e := codec.HashCertificate(auth)
		if e != nil || hash != c.Body.AuthorizationHash || !quota.SameReservation(auth.Body.Reservation, c.Body.Reservation) {
			return core.ErrSigningInputMismatch
		}
		if e = checkReplacementCertificate(ctx, tx, c, expected, current); e != nil {
			return e
		}
		entry, e := readQuotaEntry(ctx, tx, current.Ref)
		if e != nil {
			return e
		}
		if entry.State != quota.Reserved {
			return core.ErrInvalidTransition
		}
		nextEntry := entry.Clone()
		nextEntry.State = quota.Exposed
		nextEntry.Version++
		nextEntry.UpdatedAt = c.Body.CreatedAt
		if e = entry.ValidateUpdate(nextEntry); e != nil {
			return e
		}
		raw, e := json.Marshal(nextEntry)
		if e != nil {
			return e
		}
		next := current
		next.State = model.Exposed
		next.Version++
		next.UpdatedAt = c.Body.CreatedAt
		if e = writeQuotaHead(ctx, tx, expected, c.Body.CreatedAt, false); e != nil {
			return e
		}
		result, e := tx.ExecContext(ctx, "UPDATE main.quota_variant_entries SET state=?,version=?,encoded=? WHERE instance_id=? AND request_id=? AND state=? AND version=?", nextEntry.State, int64(nextEntry.Version), raw, current.Ref.Wallet.InstanceID, current.Ref.RequestID, entry.State, int64(entry.Version))
		if e != nil || exactlyOne(result) != nil {
			return core.ErrStorageFailure
		}
		if e = updateReplacement(ctx, tx, current, next); e != nil {
			return core.ErrStorageFailure
		}
		if e = saveReplacementCertificate(ctx, tx, c); e != nil {
			return core.ErrStorageFailure
		}
		return nil
	})
}

// The finality consumer verifies settlement before reducing occupied quota.
func verifyReplacementSettlement(ctx context.Context, tx *sql.Tx, e quota.Entry) error {
	return verifyVariantFinalityRecord(ctx, tx, e)
}
