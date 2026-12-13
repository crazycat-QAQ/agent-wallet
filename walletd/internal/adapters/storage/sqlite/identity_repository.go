//go:build linux || darwin

package sqlite

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

type identityRepository struct{ scope *transactionScope }

var _ storageports.IdentityRepository = (*identityRepository)(nil)

const credentialColumns = "credential_version,public_key,key_id,status,state_version,created_at,updated_at"

const ownerColumns = "instance_id," + credentialColumns

const deviceColumns = "instance_id,device_id,subject_instance_id,node_role,secret_logical_key,secret_version," + credentialColumns

const agentColumns = "instance_id,wallet_id,agent_id,binding_version,scopes," + credentialColumns

type credentialRow struct {
	generation, state int64
	public, id        []byte
	status            identitymodel.CredentialStatus
	created, updated  string
}

func (r *credentialRow) dest() []any {
	return []any{&r.generation, &r.public, &r.id, &r.status, &r.state, &r.created, &r.updated}
}

func (r credentialRow) values() (identitymodel.CredentialVersion, identitymodel.CredentialKey, identitymodel.CredentialStatus, domaincore.RecordVersion, error) {
	var key identitymodel.CredentialKey
	if r.generation <= 0 || len(r.public) != 32 || len(r.id) != 32 {
		return 0, key, "", domaincore.RecordVersion{}, domaincore.ErrStorageFailure
	}
	copy(key.PublicKey[:], r.public)
	copy(key.KeyID[:], r.id)
	record, err := storedVersion(r.state, r.created, r.updated)
	if err != nil || key.Validate() != nil || !r.status.Valid() {
		return 0, identitymodel.CredentialKey{}, "", domaincore.RecordVersion{}, domaincore.ErrStorageFailure
	}
	return identitymodel.CredentialVersion(r.generation), key, r.status, record, nil
}

func scanOwner(row rowScanner) (v identitymodel.OwnerCredential, err error) {
	var c credentialRow
	if err = row.Scan(append([]any{&v.Ref.InstanceID}, c.dest()...)...); err != nil {
		return identitymodel.OwnerCredential{}, rowError(err)
	}
	v.Ref.CredentialVersion, v.Key, v.Status, v.RecordVersion, err = c.values()
	if err != nil || v.Validate() != nil {
		return identitymodel.OwnerCredential{}, domaincore.ErrStorageFailure
	}
	return v, nil
}

func scanDevice(row rowScanner) (v identitymodel.DeviceCredential, err error) {
	var c credentialRow
	var logical string
	var secret int64
	if err = row.Scan(append([]any{&v.Ref.InstanceID, &v.Ref.DeviceID, &v.SubjectInstanceID, &v.NodeRole, &logical, &secret}, c.dest()...)...); err != nil {
		return identitymodel.DeviceCredential{}, rowError(err)
	}
	v.Ref.CredentialVersion, v.Key, v.Status, v.RecordVersion, err = c.values()
	if secret < 0 {
		return identitymodel.DeviceCredential{}, domaincore.ErrStorageFailure
	}
	v.SecretVersion = domaincore.StateVersion(secret)
	if logical != "" {
		v.SecretRef = secretmodel.SecretKey{Scope: secretmodel.SecretScope{Kind: secretmodel.ScopeInstance, InstanceID: v.Ref.InstanceID}, Type: secretmodel.SecretDeviceAudit, LogicalKey: logical}
	}
	if err != nil || v.Validate() != nil {
		return identitymodel.DeviceCredential{}, domaincore.ErrStorageFailure
	}
	return v, nil
}

func scanAgent(row rowScanner) (v identitymodel.AgentCredential, err error) {
	var c credentialRow
	var binding int64
	var scopes string
	if err = row.Scan(append([]any{&v.Ref.Wallet.InstanceID, &v.Ref.Wallet.WalletID, &v.Ref.AgentID, &binding, &scopes}, c.dest()...)...); err != nil {
		return identitymodel.AgentCredential{}, rowError(err)
	}
	v.Ref.CredentialVersion, v.Key, v.Status, v.RecordVersion, err = c.values()
	if err != nil || binding <= 0 || len(scopes) > 2048 || json.Unmarshal([]byte(scopes), &v.Scopes) != nil {
		return identitymodel.AgentCredential{}, domaincore.ErrStorageFailure
	}
	canonical, e := json.Marshal(v.Scopes)
	if e != nil || !bytes.Equal(canonical, []byte(scopes)) {
		return identitymodel.AgentCredential{}, domaincore.ErrStorageFailure
	}
	v.BindingVersion = domaincore.StateVersion(binding)
	if v.Validate() != nil {
		return identitymodel.AgentCredential{}, domaincore.ErrStorageFailure
	}
	return v.Clone(), nil
}

func credentialArgs(version identitymodel.CredentialVersion, key identitymodel.CredentialKey, status identitymodel.CredentialStatus, record domaincore.RecordVersion) []any {
	return []any{int64(version), key.PublicKey[:], key.KeyID[:], status, int64(record.Version), record.CreatedAt.UTC().Format(businessTimeLayout), record.UpdatedAt.UTC().Format(businessTimeLayout)}
}

func getOwner(ctx context.Context, tx *sql.Tx, ref identitymodel.OwnerCredentialRef) (identitymodel.OwnerCredential, error) {
	if reads := peerReads(ctx); reads != nil && reads.activeOwner != nil && reads.activeOwner.Ref == ref {
		return *reads.activeOwner, nil
	}
	v, err := scanOwner(tx.QueryRowContext(ctx, "SELECT "+ownerColumns+" FROM main.owner_credentials WHERE instance_id=? AND credential_version=?", ref.InstanceID, int64(ref.CredentialVersion)))
	if err == nil && v.Ref != ref {
		return identitymodel.OwnerCredential{}, domaincore.ErrStorageFailure
	}
	return v, err
}

func getDevice(ctx context.Context, tx *sql.Tx, ref identitymodel.DeviceCredentialRef) (identitymodel.DeviceCredential, error) {
	if reads := peerReads(ctx); reads != nil && reads.activeDevice != nil && reads.activeDevice.Ref == ref {
		return *reads.activeDevice, nil
	}
	v, err := scanDevice(tx.QueryRowContext(ctx, "SELECT "+deviceColumns+" FROM main.device_credentials WHERE instance_id=? AND device_id=? AND credential_version=?", ref.InstanceID, ref.DeviceID, int64(ref.CredentialVersion)))
	if err == nil && v.Ref != ref {
		return identitymodel.DeviceCredential{}, domaincore.ErrStorageFailure
	}
	return v, err
}

func getAgent(ctx context.Context, tx *sql.Tx, ref identitymodel.AgentCredentialRef) (identitymodel.AgentCredential, error) {
	v, err := scanAgent(tx.QueryRowContext(ctx, "SELECT "+agentColumns+" FROM main.agent_credentials WHERE instance_id=? AND wallet_id=? AND agent_id=? AND credential_version=?", ref.Wallet.InstanceID, ref.Wallet.WalletID, ref.AgentID, int64(ref.CredentialVersion)))
	if err == nil && v.Ref != ref {
		return identitymodel.AgentCredential{}, domaincore.ErrStorageFailure
	}
	return v, err
}

// Table/column/predicate arguments below are private, fixed literals only.
// Caller values always use bound parameters; no uploaded SQL or table names.
func latestCredential(ctx context.Context, tx *sql.Tx, table, column, predicate string, args ...any) (uint64, error) {
	var v sql.NullInt64
	if err := tx.QueryRowContext(ctx, "SELECT max("+column+") FROM main."+table+" WHERE "+predicate, args...).Scan(&v); err != nil {
		return 0, err
	}
	if !v.Valid {
		return 0, nil
	}
	if v.Int64 <= 0 {
		return 0, domaincore.ErrStorageFailure
	}
	return uint64(v.Int64), nil
}

func nextCredential(got, want uint64) error {
	if want == domaincore.MaxVersion || got != want+1 {
		return domaincore.ErrVersionConflict
	}
	return nil
}

func latestActivation(ctx context.Context, tx *sql.Tx, table, predicate string, version identitymodel.CredentialVersion, args ...any) error {
	latest, err := latestCredential(ctx, tx, table, "credential_version", predicate, args...)
	if err != nil {
		return err
	}
	if latest != uint64(version) {
		return domaincore.ErrInvalidTransition
	}
	return nil
}

func oneActive(ctx context.Context, tx *sql.Tx, table, predicate string, args ...any) error {
	var n int
	if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM main."+table+" WHERE status='ACTIVE' AND "+predicate, args...).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		return domaincore.ErrNotFound
	}
	if n != 1 {
		return domaincore.ErrStorageFailure
	}
	return nil
}

func credentialWallet(ctx context.Context, tx *sql.Tx, ref domaincore.WalletRef) error {
	p, err := requireInstance(ctx, tx, ref.InstanceID)
	if err != nil {
		return err
	}
	_, err = readWallet(ctx, tx, ref, p)
	return err
}

func deviceSecretAvailable(ctx context.Context, tx *sql.Tx, v identitymodel.DeviceCredential) error {
	if v.SubjectInstanceID != v.Ref.InstanceID {
		return nil
	}
	_, version, deleted, err := readBlob(ctx, tx, v.SecretRef)
	if err != nil {
		return err
	}
	if deleted {
		return domaincore.ErrNotFound
	}
	if version != v.SecretVersion {
		return domaincore.ErrVersionConflict
	}
	return nil
}

// A key cannot move to a different identity or role, even after revocation.
// This check runs under the same BEGIN IMMEDIATE transaction as the write.
func credentialKeyUnused(ctx context.Context, tx *sql.Tx, kind string, key identitymodel.CredentialKey, id domaincore.InstanceID, deviceID string, wallet domaincore.WalletID, agentID string) error {
	queries := []struct {
		q    string
		args []any
	}{
		{"SELECT count(*) FROM main.owner_credentials WHERE instance_id=? AND key_id=? AND ?!='owner'", []any{id, key.KeyID[:], kind}},
		{"SELECT count(*) FROM main.device_credentials WHERE instance_id=? AND key_id=? AND (?!='device' OR device_id!=?)", []any{id, key.KeyID[:], kind, deviceID}},
		{"SELECT count(*) FROM main.agent_credentials WHERE instance_id=? AND key_id=? AND (?!='agent' OR wallet_id!=? OR agent_id!=?)", []any{id, key.KeyID[:], kind, wallet, agentID}},
		{"SELECT count(*) FROM main.instance_init_bindings WHERE instance_id=? AND owner_public_key=? AND ?!='owner'", []any{id, key.PublicKey[:], kind}},
		{"SELECT count(*) FROM main.instance_initial_identities WHERE instance_id=? AND (audit_public_key=? OR (device_public_key=? AND ?!='device'))", []any{id, key.PublicKey[:], key.PublicKey[:], kind}},
	}
	for _, query := range queries {
		var n int
		if err := tx.QueryRowContext(ctx, query.q, query.args...).Scan(&n); err != nil {
			return err
		}
		if n != 0 {
			return domaincore.ErrInvalidArgument
		}
	}
	return nil
}

func (r *identityRepository) CreateOwner(ctx context.Context, v identitymodel.OwnerCredential) error {
	return r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if err := v.ValidateCreate(); err != nil {
			return err
		}
		if _, err := requireInstance(ctx, tx, v.Ref.InstanceID); err != nil {
			return err
		}
		if _, err := getOwner(ctx, tx, v.Ref); err == nil {
			return domaincore.ErrAlreadyExists
		} else if !errors.Is(err, domaincore.ErrNotFound) {
			return err
		}
		latest, err := latestCredential(ctx, tx, "owner_credentials", "credential_version", "instance_id=?", v.Ref.InstanceID)
		if err != nil {
			return err
		}
		if err = nextCredential(uint64(v.Ref.CredentialVersion), latest); err != nil {
			return err
		}
		if err = credentialKeyUnused(ctx, tx, "owner", v.Key, v.Ref.InstanceID, "", "", ""); err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx, "INSERT INTO main.owner_credentials("+ownerColumns+") VALUES(?,?,?,?,?,?,?,?)", append([]any{v.Ref.InstanceID}, credentialArgs(v.Ref.CredentialVersion, v.Key, v.Status, v.RecordVersion)...)...)
		if err != nil {
			return insertError(err)
		}
		return exactlyOne(result)
	})
}

func (r *identityRepository) GetOwner(ctx context.Context, ref identitymodel.OwnerCredentialRef) (result identitymodel.OwnerCredential, err error) {
	err = r.scope.read(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if e := ref.Validate(); e != nil {
			return e
		}
		if _, e := requireInstance(ctx, tx, ref.InstanceID); e != nil {
			return e
		}
		var e error
		result, e = getOwner(ctx, tx, ref)
		return e
	})
	if err != nil {
		return identitymodel.OwnerCredential{}, err
	}
	return result, nil
}

func (r *identityRepository) GetActiveOwner(ctx context.Context, id domaincore.InstanceID) (result identitymodel.OwnerCredential, err error) {
	err = r.scope.read(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if !id.Valid() {
			return domaincore.ErrInvalidArgument
		}
		reads := peerReads(ctx)
		if reads != nil && reads.activeOwner != nil && reads.activeOwner.Ref.InstanceID == id {
			result = *reads.activeOwner
			return nil
		}
		if _, e := requireInstance(ctx, tx, id); e != nil {
			return e
		}
		if e := oneActive(ctx, tx, "owner_credentials", "instance_id=?", id); e != nil {
			return e
		}
		var e error
		result, e = scanOwner(tx.QueryRowContext(ctx, "SELECT "+ownerColumns+" FROM main.owner_credentials WHERE instance_id=? AND status='ACTIVE'", id))
		if e == nil && result.Ref.InstanceID != id {
			return domaincore.ErrStorageFailure
		}
		if e == nil && reads != nil {
			saved := result
			reads.activeOwner = &saved
		}
		return e
	})
	if err != nil {
		return identitymodel.OwnerCredential{}, err
	}
	return result, nil
}

func (r *identityRepository) CompareAndSetOwner(ctx context.Context, expected domaincore.StateVersion, next identitymodel.OwnerCredential) error {
	return r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if err := validExpectedVersion(expected); err != nil {
			return err
		}
		if err := next.Validate(); err != nil {
			return err
		}
		if _, err := requireInstance(ctx, tx, next.Ref.InstanceID); err != nil {
			return err
		}
		old, err := getOwner(ctx, tx, next.Ref)
		if err != nil {
			return err
		}
		if err = old.ValidateUpdate(expected, next); err != nil {
			return err
		}
		if next.Status == identitymodel.CredentialActive {
			if err = latestActivation(ctx, tx, "owner_credentials", "instance_id=?", next.Ref.CredentialVersion, next.Ref.InstanceID); err != nil {
				return err
			}
		}
		result, err := tx.ExecContext(ctx, "UPDATE main.owner_credentials SET status=?,state_version=?,updated_at=? WHERE instance_id=? AND credential_version=? AND state_version=?", next.Status, int64(next.Version), next.UpdatedAt.UTC().Format(businessTimeLayout), next.Ref.InstanceID, int64(next.Ref.CredentialVersion), int64(expected))
		if err != nil {
			return insertError(err)
		}
		return exactlyOne(result)
	})
}

func (r *identityRepository) CreateDevice(ctx context.Context, v identitymodel.DeviceCredential) error {
	return r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if err := v.ValidateCreate(); err != nil {
			return err
		}
		if _, err := requireInstance(ctx, tx, v.Ref.InstanceID); err != nil {
			return err
		}
		if _, err := getDevice(ctx, tx, v.Ref); err == nil {
			return domaincore.ErrAlreadyExists
		} else if !errors.Is(err, domaincore.ErrNotFound) {
			return err
		}
		latest, err := latestCredential(ctx, tx, "device_credentials", "credential_version", "instance_id=? AND device_id=?", v.Ref.InstanceID, v.Ref.DeviceID)
		if err != nil {
			return err
		}
		if err = nextCredential(uint64(v.Ref.CredentialVersion), latest); err != nil {
			return err
		}
		if latest != 0 {
			old, e := getDevice(ctx, tx, identitymodel.DeviceCredentialRef{DeviceSubjectRef: v.Ref.DeviceSubjectRef, CredentialVersion: identitymodel.CredentialVersion(latest)})
			if e != nil {
				return e
			}
			if old.SubjectInstanceID != v.SubjectInstanceID || old.NodeRole != v.NodeRole {
				return domaincore.ErrImmutableField
			}
		}
		if err = deviceSecretAvailable(ctx, tx, v); err != nil {
			return err
		}
		if err = credentialKeyUnused(ctx, tx, "device", v.Key, v.Ref.InstanceID, v.Ref.DeviceID, "", ""); err != nil {
			return err
		}
		args := []any{v.Ref.InstanceID, v.Ref.DeviceID, v.SubjectInstanceID, v.NodeRole, v.SecretRef.LogicalKey, int64(v.SecretVersion)}
		args = append(args, credentialArgs(v.Ref.CredentialVersion, v.Key, v.Status, v.RecordVersion)...)
		result, err := tx.ExecContext(ctx, "INSERT INTO main.device_credentials("+deviceColumns+") VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)", args...)
		if err != nil {
			return insertError(err)
		}
		return exactlyOne(result)
	})
}

func (r *identityRepository) GetDevice(ctx context.Context, ref identitymodel.DeviceCredentialRef) (result identitymodel.DeviceCredential, err error) {
	err = r.scope.read(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if e := ref.Validate(); e != nil {
			return e
		}
		if _, e := requireInstance(ctx, tx, ref.InstanceID); e != nil {
			return e
		}
		var e error
		result, e = getDevice(ctx, tx, ref)
		return e
	})
	if err != nil {
		return identitymodel.DeviceCredential{}, err
	}
	return result, nil
}

func (r *identityRepository) GetActiveDevice(ctx context.Context, ref identitymodel.DeviceSubjectRef) (result identitymodel.DeviceCredential, err error) {
	err = r.scope.read(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if e := ref.Validate(); e != nil {
			return e
		}
		reads := peerReads(ctx)
		if reads != nil && reads.activeDevice != nil && reads.activeDevice.Ref.DeviceSubjectRef == ref {
			result = *reads.activeDevice
			return nil
		}
		if _, e := requireInstance(ctx, tx, ref.InstanceID); e != nil {
			return e
		}
		if e := oneActive(ctx, tx, "device_credentials", "instance_id=? AND device_id=?", ref.InstanceID, ref.DeviceID); e != nil {
			return e
		}
		var e error
		result, e = scanDevice(tx.QueryRowContext(ctx, "SELECT "+deviceColumns+" FROM main.device_credentials WHERE instance_id=? AND device_id=? AND status='ACTIVE'", ref.InstanceID, ref.DeviceID))
		if e == nil && result.Ref.DeviceSubjectRef != ref {
			return domaincore.ErrStorageFailure
		}
		if e == nil && reads != nil {
			saved := result
			reads.activeDevice = &saved
		}
		return e
	})
	if err != nil {
		return identitymodel.DeviceCredential{}, err
	}
	return result, nil
}

func (r *identityRepository) CompareAndSetDevice(ctx context.Context, expected domaincore.StateVersion, next identitymodel.DeviceCredential) error {
	return r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if err := validExpectedVersion(expected); err != nil {
			return err
		}
		if err := next.Validate(); err != nil {
			return err
		}
		if _, err := requireInstance(ctx, tx, next.Ref.InstanceID); err != nil {
			return err
		}
		old, err := getDevice(ctx, tx, next.Ref)
		if err != nil {
			return err
		}
		if err = old.ValidateUpdate(expected, next); err != nil {
			return err
		}
		if next.Status == identitymodel.CredentialActive {
			if err = latestActivation(ctx, tx, "device_credentials", "instance_id=? AND device_id=?", next.Ref.CredentialVersion, next.Ref.InstanceID, next.Ref.DeviceID); err != nil {
				return err
			}
			if err = deviceSecretAvailable(ctx, tx, next); err != nil {
				return err
			}
		}
		result, err := tx.ExecContext(ctx, "UPDATE main.device_credentials SET status=?,state_version=?,updated_at=? WHERE instance_id=? AND device_id=? AND credential_version=? AND state_version=?", next.Status, int64(next.Version), next.UpdatedAt.UTC().Format(businessTimeLayout), next.Ref.InstanceID, next.Ref.DeviceID, int64(next.Ref.CredentialVersion), int64(expected))
		if err != nil {
			return insertError(err)
		}
		return exactlyOne(result)
	})
}

func (r *identityRepository) CreateAgent(ctx context.Context, v identitymodel.AgentCredential) error {
	return r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if err := v.ValidateCreate(); err != nil {
			return err
		}
		if err := credentialWallet(ctx, tx, v.Ref.Wallet); err != nil {
			return err
		}
		if _, err := getAgent(ctx, tx, v.Ref); err == nil {
			return domaincore.ErrAlreadyExists
		} else if !errors.Is(err, domaincore.ErrNotFound) {
			return err
		}
		latest, err := latestCredential(ctx, tx, "agent_credentials", "credential_version", "instance_id=? AND wallet_id=? AND agent_id=?", v.Ref.Wallet.InstanceID, v.Ref.Wallet.WalletID, v.Ref.AgentID)
		if err != nil {
			return err
		}
		if err = nextCredential(uint64(v.Ref.CredentialVersion), latest); err != nil {
			return err
		}
		binding, err := latestCredential(ctx, tx, "agent_credentials", "binding_version", "instance_id=? AND wallet_id=?", v.Ref.Wallet.InstanceID, v.Ref.Wallet.WalletID)
		if err != nil {
			return err
		}
		if err = nextCredential(uint64(v.BindingVersion), binding); err != nil {
			return err
		}
		if err = claimAgentWallet(ctx, tx, v.Ref.Wallet, v.Key, true); err != nil {
			return err
		}
		if err = credentialKeyUnused(ctx, tx, "agent", v.Key, v.Ref.Wallet.InstanceID, "", v.Ref.Wallet.WalletID, v.Ref.AgentID); err != nil {
			return err
		}
		scopes, err := json.Marshal(v.Scopes)
		if err != nil {
			return domaincore.ErrInvalidArgument
		}
		args := []any{v.Ref.Wallet.InstanceID, v.Ref.Wallet.WalletID, v.Ref.AgentID, int64(v.BindingVersion), string(scopes)}
		args = append(args, credentialArgs(v.Ref.CredentialVersion, v.Key, v.Status, v.RecordVersion)...)
		result, err := tx.ExecContext(ctx, "INSERT INTO main.agent_credentials("+agentColumns+") VALUES(?,?,?,?,?,?,?,?,?,?,?,?)", args...)
		if err != nil {
			return insertError(err)
		}
		return exactlyOne(result)
	})
}

func (r *identityRepository) GetAgent(ctx context.Context, ref identitymodel.AgentCredentialRef) (result identitymodel.AgentCredential, err error) {
	err = r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if e := ref.Validate(); e != nil {
			return e
		}
		if e := credentialWallet(ctx, tx, ref.Wallet); e != nil {
			return e
		}
		var e error
		result, e = getAgent(ctx, tx, ref)
		return e
	})
	if err != nil {
		return identitymodel.AgentCredential{}, err
	}
	return result.Clone(), nil
}

func (r *identityRepository) GetActiveAgent(ctx context.Context, ref domaincore.WalletRef) (result identitymodel.AgentCredential, err error) {
	err = r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if e := ref.Validate(); e != nil {
			return e
		}
		if e := credentialWallet(ctx, tx, ref); e != nil {
			return e
		}
		if e := oneActive(ctx, tx, "agent_credentials", "instance_id=? AND wallet_id=?", ref.InstanceID, ref.WalletID); e != nil {
			return e
		}
		var e error
		result, e = scanAgent(tx.QueryRowContext(ctx, "SELECT "+agentColumns+" FROM main.agent_credentials WHERE instance_id=? AND wallet_id=? AND status='ACTIVE'", ref.InstanceID, ref.WalletID))
		if e == nil && result.Ref.Wallet != ref {
			return domaincore.ErrStorageFailure
		}
		return e
	})
	if err != nil {
		return identitymodel.AgentCredential{}, err
	}
	return result.Clone(), nil
}

func (r *identityRepository) CompareAndSetAgent(ctx context.Context, expected domaincore.StateVersion, next identitymodel.AgentCredential) error {
	return r.scope.use(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if err := validExpectedVersion(expected); err != nil {
			return err
		}
		if err := next.Validate(); err != nil {
			return err
		}
		if err := credentialWallet(ctx, tx, next.Ref.Wallet); err != nil {
			return err
		}
		old, err := getAgent(ctx, tx, next.Ref)
		if err != nil {
			return err
		}
		if err = old.ValidateUpdate(expected, next); err != nil {
			return err
		}
		if next.Status == identitymodel.CredentialActive {
			if err = latestActivation(ctx, tx, "agent_credentials", "instance_id=? AND wallet_id=? AND agent_id=?", next.Ref.CredentialVersion, next.Ref.Wallet.InstanceID, next.Ref.Wallet.WalletID, next.Ref.AgentID); err != nil {
				return err
			}
			binding, e := latestCredential(ctx, tx, "agent_credentials", "binding_version", "instance_id=? AND wallet_id=?", next.Ref.Wallet.InstanceID, next.Ref.Wallet.WalletID)
			if e != nil {
				return e
			}
			if binding != uint64(next.BindingVersion) {
				return domaincore.ErrInvalidTransition
			}
		}
		result, err := tx.ExecContext(ctx, "UPDATE main.agent_credentials SET status=?,state_version=?,updated_at=? WHERE instance_id=? AND wallet_id=? AND agent_id=? AND credential_version=? AND state_version=?", next.Status, int64(next.Version), next.UpdatedAt.UTC().Format(businessTimeLayout), next.Ref.Wallet.InstanceID, next.Ref.Wallet.WalletID, next.Ref.AgentID, int64(next.Ref.CredentialVersion), int64(expected))
		if err != nil {
			return insertError(err)
		}
		return exactlyOne(result)
	})
}
