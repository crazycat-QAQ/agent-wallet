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
	audit "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/audit"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/management"
	wallet "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
)

type managementRepository struct{ scope *transactionScope }

func verifyManagement(ctx context.Context, tx *sql.Tx, r model.Record, running bool) error {
	b := r.Request.Body
	p := r.Request.Proof
	m := p.Message
	h := m.Header
	if b.Validate() != nil || p.Validate() != nil || !core.ValidTime(r.CreatedAt) || uint64(r.TargetVersion) > core.MaxVersion {
		return core.ErrInvalidArgument
	}
	c, _ := canonical.NewManagementCodec()
	hash, e := c.HashManagement(b)
	rule, _ := b.Action.Permission()
	if sealed := model.SealedAction(b.Action); sealed != "" {
		alt, _ := sealed.Permission()
		if h.BodyType == alt.BodyType {
			rule = alt
		}
	}
	if e != nil || r.BodyHash != hash || h.BodyHash != hash || h.BodyType != rule.BodyType || h.Domain != rule.Domain || h.Resource != b.Resource() || h.Environment != b.Environment || m.Request.RequestID != string(b.Operation) {
		return core.ErrAuthenticationFailed
	}
	i, e := requireInstance(ctx, tx, b.Instance)
	if e != nil || i.NodeRole != core.RoleLocal || i.Environment != b.Environment {
		return core.ErrScopeMismatch
	}
	owner, e := getOwner(ctx, tx, identity.OwnerCredentialRef{InstanceID: b.Instance, CredentialVersion: identity.CredentialVersion(h.CredentialVersion)})
	if e != nil || owner.Key.KeyID != h.KeyID {
		return core.ErrAuthenticationFailed
	}
	pc, _ := canonical.New()
	sig, _ := crypt.New(pc)
	if e = sig.VerifyOwnerCommand(ctx, owner.Key.PublicKey, p); e != nil {
		return e
	}
	sh, e := pc.HashOwnerCommand(m)
	raw, x := pc.EncodeSignedOwnerCommand(p)
	if e != nil || x != nil || sh != r.CommandHash || identity.MessageDigest(authenticatedEnvelopeHash(h.Domain, raw)) != r.ProofHash {
		return core.ErrStorageFailure
	}
	rr, e := readReplay(ctx, tx, identity.ReplayRef{Subject: identity.ReplaySubject{InstanceID: b.Instance, Kind: identity.PrincipalOwner, PrincipalID: string(b.Instance), CredentialVersion: identity.CredentialVersion(h.CredentialVersion)}, MessageID: m.MessageID})
	if e != nil || rr.OperationID != b.Operation || rr.SigningHash != r.CommandHash || rr.ProofHash != r.ProofHash || rr.Domain != h.Domain || rr.Proof.Sequence != m.CommandSequence {
		return core.ErrAuthenticationFailed
	}
	op, e := readOperation(ctx, tx, b.Ref())
	if e != nil {
		return e
	}
	want := core.OperationSucceeded
	if running {
		want = core.OperationRunning
	}
	if op.Kind != core.OperationAuthenticatedRequest || op.State != want {
		return core.ErrInvalidTransition
	}
	if !running {
		expected, e := json.Marshal(model.Ack{OperationID: b.Operation, BodyHash: r.BodyHash, WalletVersion: r.TargetVersion})
		if e != nil || !bytes.Equal(expected, op.Result) {
			return core.ErrStorageFailure
		}
	}
	if r.CreatedAt.UnixMilli() >= int64(m.Expiry) || r.CreatedAt.UnixMilli()+30000 < int64(m.IssuedAt) {
		return core.ErrAuthenticationExpired
	}
	return nil
}
func readManagement(ctx context.Context, tx *sql.Tx, ref core.OperationRef) (out model.Record, err error) {
	var body, proof, bh, ch, ph []byte
	var action, at string
	var version int64
	err = tx.QueryRowContext(ctx, "SELECT action,body,proof,body_hash,command_hash,proof_hash,target_version,created_at FROM main.local_management_requests WHERE instance_id=? AND wallet_id=? AND operation_id=?", ref.Scope.InstanceID, ref.Scope.WalletID, ref.OperationID).Scan(&action, &body, &proof, &bh, &ch, &ph, &version, &at)
	if err != nil {
		return out, rowError(err)
	}
	c, _ := canonical.NewManagementCodec()
	pc, _ := canonical.New()
	out.Request.Body, err = c.DecodeManagement(body)
	if err != nil {
		return model.Record{}, core.ErrStorageFailure
	}
	out.Request.Proof, err = pc.DecodeSignedOwnerCommand(proof)
	if err != nil || out.Request.Body.Ref() != ref || string(out.Request.Body.Action) != action || len(bh) != 32 || len(ch) != 32 || len(ph) != 32 || version < 0 {
		return model.Record{}, core.ErrStorageFailure
	}
	copy(out.BodyHash[:], bh)
	copy(out.CommandHash[:], ch)
	copy(out.ProofHash[:], ph)
	out.TargetVersion = core.StateVersion(version)
	out.CreatedAt, err = storedTime(at)
	if err != nil {
		return model.Record{}, err
	}
	if err = verifyManagement(ctx, tx, out, false); err != nil {
		return model.Record{}, err
	}
	return out, nil
}
func (r *managementRepository) Create(ctx context.Context, v model.Record) error {
	return r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if e := verifyManagement(ctx, tx, v, true); e != nil {
			return e
		}
		c, _ := canonical.NewManagementCodec()
		pc, _ := canonical.New()
		raw, e := c.EncodeManagement(v.Request.Body)
		if e != nil {
			return e
		}
		proof, e := pc.EncodeSignedOwnerCommand(v.Request.Proof)
		if e != nil {
			return e
		}
		b := v.Request.Body
		_, e = tx.ExecContext(ctx, "INSERT INTO main.local_management_requests(instance_id,wallet_id,operation_id,action,body,proof,body_hash,command_hash,proof_hash,target_version,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)", b.Instance, b.Wallet, b.Operation, b.Action, raw, proof, v.BodyHash[:], v.CommandHash[:], v.ProofHash[:], int64(v.TargetVersion), v.CreatedAt.UTC().Format(businessTimeLayout))
		if e != nil {
			return core.ErrStorageFailure
		}
		return nil
	})
}
func (r *managementRepository) Get(ctx context.Context, ref core.OperationRef) (out model.Record, err error) {
	err = r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		var e error
		out, e = readManagement(ctx, tx, ref)
		return e
	})
	if err != nil {
		out = model.Record{}
	}
	return
}
func (r *managementRepository) SetActivation(ctx context.Context, ref core.WalletRef, op core.OperationRef) error {
	return r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if op.Scope != (core.OperationScope{InstanceID: ref.InstanceID, WalletID: ref.WalletID}) {
			return core.ErrScopeMismatch
		}
		var action string
		e := tx.QueryRowContext(ctx, "SELECT action FROM main.local_management_requests WHERE instance_id=? AND wallet_id=? AND operation_id=?", ref.InstanceID, ref.WalletID, op.OperationID).Scan(&action)
		if e != nil || action != string(model.Activate) {
			return core.ErrInvalidTransition
		}
		_, e = tx.ExecContext(ctx, "INSERT INTO main.local_wallet_activation_intents(instance_id,wallet_id,operation_id) VALUES(?,?,?) ON CONFLICT(instance_id,wallet_id) DO UPDATE SET operation_id=excluded.operation_id", ref.InstanceID, ref.WalletID, op.OperationID)
		return e
	})
}
func (r *managementRepository) Activation(ctx context.Context, ref core.WalletRef) (out model.Record, err error) {
	err = r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		var op core.OperationID
		e := tx.QueryRowContext(ctx, "SELECT operation_id FROM main.local_wallet_activation_intents WHERE instance_id=? AND wallet_id=?", ref.InstanceID, ref.WalletID).Scan(&op)
		if e != nil {
			return rowError(e)
		}
		out, e = readManagement(ctx, tx, core.OperationRef{Scope: core.OperationScope{InstanceID: ref.InstanceID, WalletID: ref.WalletID}, OperationID: op})
		return e
	})
	if err != nil {
		out = model.Record{}
	}
	return
}
func (r *managementRepository) PutArtifact(ctx context.Context, a model.Artifact) error {
	return r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		v, e := readManagement(ctx, tx, a.Request)
		if e != nil {
			return e
		}
		b := v.Request.Body
		if b.Action != model.Backup || b.WalletRef() != a.Wallet || a.ID != b.Operation || a.Package.Len() == 0 || !core.ValidTime(a.CreatedAt) {
			return core.ErrInvalidArgument
		}
		hash := a.Package.Hash()
		j, e := readManagementAudit(ctx, tx, audit.Chain{Environment: b.Environment, Wallet: a.Wallet, Actor: core.RoleLocal}, model.Event("mgmt-backup-", a.ID))
		if e != nil || j.Event.Fact.Kind != audit.WalletBackupCreated || j.Event.Fact.StateHash != hash {
			return core.ErrStorageFailure
		}
		_, e = tx.ExecContext(ctx, "INSERT INTO main.local_management_artifacts(instance_id,wallet_id,artifact_id,operation_id,package,package_hash,created_at) VALUES(?,?,?,?,?,?,?)", a.Wallet.InstanceID, a.Wallet.WalletID, a.ID, a.Request.OperationID, a.Package.Bytes(), hash[:], a.CreatedAt.UTC().Format(businessTimeLayout))
		return e
	})
}
func (r *managementRepository) Artifact(ctx context.Context, ref core.WalletRef, id core.OperationID) (out model.Artifact, err error) {
	err = r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		var raw, hash []byte
		var at string
		out.Wallet = ref
		out.ID = id
		out.Request.Scope = core.OperationScope{InstanceID: ref.InstanceID, WalletID: ref.WalletID}
		e := tx.QueryRowContext(ctx, "SELECT operation_id,package,package_hash,created_at FROM main.local_management_artifacts WHERE instance_id=? AND wallet_id=? AND artifact_id=?", ref.InstanceID, ref.WalletID, id).Scan(&out.Request.OperationID, &raw, &hash, &at)
		if e != nil {
			return rowError(e)
		}
		v, e := readManagement(ctx, tx, out.Request)
		if e != nil {
			return e
		}
		if v.Request.Body.Action != model.Backup || out.Request.OperationID != id {
			return core.ErrStorageFailure
		}
		out.Package, e = wallet.NewLocalHDRecoveryPackage(raw)
		if e != nil {
			return e
		}
		h := out.Package.Hash()
		if len(hash) != 32 || !bytes.Equal(hash, h[:]) {
			return core.ErrStorageFailure
		}
		out.CreatedAt, e = storedTime(at)
		if e != nil {
			return e
		}
		j, e := readManagementAudit(ctx, tx, audit.Chain{Environment: v.Request.Body.Environment, Wallet: ref, Actor: core.RoleLocal}, model.Event("mgmt-backup-", id))
		if e != nil || j.Event.Fact.Kind != audit.WalletBackupCreated || j.Event.Fact.StateHash != h {
			return core.ErrStorageFailure
		}
		return nil
	})
	if err != nil {
		out = model.Artifact{}
	}
	return
}

func readManagementAudit(ctx context.Context, tx *sql.Tx, c audit.Chain, event model.EventRef) (audit.SignedEvent, error) {
	for _, id := range event.IDs(c.Wallet) {
		v, e := readAudit(ctx, tx, c, id)
		if e == nil {
			return v, nil
		}
		if !errors.Is(e, core.ErrNotFound) && !errors.Is(e, core.ErrScopeMismatch) {
			return audit.SignedEvent{}, e
		}
	}
	return audit.SignedEvent{}, core.ErrNotFound
}

func (r *managementRepository) CompleteRemoteAction(ctx context.Context, ref core.OperationRef) error {
	return r.scope.use(ctx, func(c context.Context, tx *sql.Tx) error {
		record, e := readManagement(c, tx, ref)
		if e != nil {
			return e
		}
		if (record.Request.Body.Action != model.VerifyBackup && record.Request.Body.Action != identity.ActionWalletUnlock) || record.Request.Proof.Message.Header.BodyType != identity.BodyType(model.SealedAction(record.Request.Body.Action)+".v1") {
			return core.ErrScopeMismatch
		}
		_, e = tx.ExecContext(c, "INSERT INTO main.local_remote_completions(instance_id,wallet_id,operation_id) VALUES(?,?,?)", ref.Scope.InstanceID, ref.Scope.WalletID, ref.OperationID)
		return e
	})
}
func (r *managementRepository) RemoteActionCompleted(ctx context.Context, ref core.OperationRef) (issued bool, err error) {
	err = r.scope.use(ctx, func(c context.Context, tx *sql.Tx) error {
		return tx.QueryRowContext(c, "SELECT EXISTS(SELECT 1 FROM main.local_remote_completions WHERE instance_id=? AND wallet_id=? AND operation_id=?)", ref.Scope.InstanceID, ref.Scope.WalletID, ref.OperationID).Scan(&issued)
	})
	return
}

func (r *managementRepository) SaveUnlockExpiry(ctx context.Context, ref core.OperationRef, expiry int64) error {
	return r.scope.use(ctx, func(c context.Context, tx *sql.Tx) error {
		_, e := tx.ExecContext(c, "INSERT INTO local_unlock_expiry VALUES(?,?,?,?) ON CONFLICT DO NOTHING", ref.Scope.InstanceID, ref.Scope.WalletID, ref.OperationID, expiry)
		return e
	})
}
func (r *managementRepository) UnlockExpiry(ctx context.Context, ref core.OperationRef) (expiry int64, err error) {
	err = r.scope.read(ctx, func(c context.Context, tx *sql.Tx) error {
		return tx.QueryRowContext(c, "SELECT expires_at FROM local_unlock_expiry WHERE instance_id=? AND wallet_id=? AND operation_id=?", ref.Scope.InstanceID, ref.Scope.WalletID, ref.OperationID).Scan(&expiry)
	})
	return
}
