//go:build linux || darwin

package sqlite

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	policy "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/policy"
	ports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

type policyRepository struct{ scope *transactionScope }

var _ ports.PolicyRepository = (*policyRepository)(nil)

const policyColumns = "instance_id,wallet_id,policy_version,manifest_hash,previous_hash,environment,key_ref,root_identity_hash,signed_manifest,activation_operation_id,created_at"

func scanPolicy(row rowScanner) (policy.Record, error) {
	var wallet core.WalletRef
	var version int64
	var hash, prev, root, encoded []byte
	var environment, keyRef, created string
	var operation core.OperationID
	if err := row.Scan(&wallet.InstanceID, &wallet.WalletID, &version, &hash, &prev, &environment, &keyRef, &root, &encoded, &operation, &created); err != nil {
		return policy.Record{}, rowError(err)
	}
	bad := func() (policy.Record, error) { return policy.Record{}, core.ErrStorageFailure }
	if version <= 0 || len(hash) != 32 || len(prev) != 32 || len(root) != 32 || len(encoded) > canonicalcbor.MaxPolicyEncodedBytes {
		return bad()
	}
	codec, err := canonicalcbor.NewPolicyManifestCodec()
	if err != nil {
		return bad()
	}
	signed, err := codec.DecodeSignedManifest(encoded)
	if err != nil {
		return bad()
	}
	h, err := codec.HashManifest(signed.Manifest)
	if err != nil {
		return bad()
	}
	at, err := storedTime(created)
	if err != nil {
		return bad()
	}
	r := policy.Record{Signed: signed, Hash: h, RootIdentityHash: [32]byte(root), ActivationOperationID: operation, CreatedAt: at}
	f := signed.Manifest.Fields()
	if r.Validate() != nil || f.Scope != (policy.Scope{Environment: environment, Wallet: wallet, KeyRef: keyRef}) || f.PolicyVersion != core.StateVersion(version) || h != policy.ManifestHash(hash) || f.PreviousPolicyHash != policy.ManifestHash(prev) {
		return bad()
	}
	return r, nil
}

func readPolicy(ctx context.Context, tx *sql.Tx, ref policy.RecordRef) (policy.Record, error) {
	r, err := scanPolicy(tx.QueryRowContext(ctx, "SELECT "+policyColumns+" FROM main.policy_manifests WHERE instance_id=? AND wallet_id=? AND policy_version=?", ref.Wallet.InstanceID, ref.Wallet.WalletID, int64(ref.Version)))
	if err == nil && r.Ref() != ref {
		return policy.Record{}, core.ErrStorageFailure
	}
	return r, err
}
func readCurrentPolicy(ctx context.Context, tx *sql.Tx, wallet core.WalletRef) (policy.Record, error) {
	var version int64
	var hash []byte
	err := tx.QueryRowContext(ctx, "SELECT policy_version,manifest_hash FROM main.policy_heads WHERE instance_id=? AND wallet_id=?", wallet.InstanceID, wallet.WalletID).Scan(&version, &hash)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return policy.Record{}, err
	}
	var count int64
	var maximum sql.NullInt64
	if e := tx.QueryRowContext(ctx, "SELECT count(*),max(policy_version) FROM main.policy_manifests WHERE instance_id=? AND wallet_id=?", wallet.InstanceID, wallet.WalletID).Scan(&count, &maximum); e != nil {
		return policy.Record{}, e
	}
	if errors.Is(err, sql.ErrNoRows) {
		var receipts int64
		if e := tx.QueryRowContext(ctx, "SELECT count(*) FROM main.policy_activation_records WHERE instance_id=? AND wallet_id=?", wallet.InstanceID, wallet.WalletID).Scan(&receipts); e != nil {
			return policy.Record{}, e
		}
		if count != 0 || receipts != 0 {
			return policy.Record{}, core.ErrStorageFailure
		}
		return policy.Record{}, core.ErrNotFound
	}
	if version <= 0 || len(hash) != 32 || count != version || !maximum.Valid || maximum.Int64 != version {
		return policy.Record{}, core.ErrStorageFailure
	}
	r, e := readPolicy(ctx, tx, policy.RecordRef{Wallet: wallet, Version: core.StateVersion(version)})
	if e != nil {
		return policy.Record{}, e
	}
	if r.Hash != policy.ManifestHash(hash) {
		return policy.Record{}, core.ErrStorageFailure
	}
	if version > 1 {
		previous, e := readPolicy(ctx, tx, policy.RecordRef{Wallet: wallet, Version: core.StateVersion(version - 1)})
		if e != nil {
			return policy.Record{}, e
		}
		if previous.Hash != r.Signed.Manifest.Fields().PreviousPolicyHash || previous.Head().Scope != r.Head().Scope || previous.RootIdentityHash != r.RootIdentityHash {
			return policy.Record{}, core.ErrStorageFailure
		}
	}
	receipt, e := scanActivation(tx.QueryRowContext(ctx, "SELECT "+activationColumns+" FROM main.policy_activation_records WHERE instance_id=? AND wallet_id=? AND operation_id=?", wallet.InstanceID, wallet.WalletID, r.ActivationOperationID))
	if e != nil {
		return policy.Record{}, core.ErrStorageFailure
	}
	if receipt.Body.ManifestHash != r.Hash || receipt.Result.PolicyVersion != r.Ref().Version || receipt.Body.Scope != r.Head().Scope || receipt.RootIdentityHash != r.RootIdentityHash || !receipt.Result.Changed || !receipt.CreatedAt.Equal(r.CreatedAt) {
		return policy.Record{}, core.ErrStorageFailure
	}
	return r, nil
}

func (r *policyRepository) GetCurrent(ctx context.Context, wallet core.WalletRef) (out policy.Record, err error) {
	err = r.scope.use(ctx, func(c context.Context, tx *sql.Tx) error {
		if wallet.Validate() != nil {
			return core.ErrInvalidArgument
		}
		if e := credentialWallet(c, tx, wallet); e != nil {
			return e
		}
		var e error
		out, e = readCurrentPolicy(c, tx, wallet)
		return e
	})
	if err != nil {
		return policy.Record{}, err
	}
	return out, nil
}
func (r *policyRepository) Get(ctx context.Context, ref policy.RecordRef) (out policy.Record, err error) {
	err = r.scope.use(ctx, func(c context.Context, tx *sql.Tx) error {
		if ref.Validate() != nil {
			return core.ErrInvalidArgument
		}
		if e := credentialWallet(c, tx, ref.Wallet); e != nil {
			return e
		}
		var e error
		out, e = readPolicy(c, tx, ref)
		return e
	})
	if err != nil {
		return policy.Record{}, err
	}
	return out, nil
}

// Storage JSON is private, closed and canonical. Public signed messages retain
// their own strict CBOR bytes rather than relying on permissive JSON decoding.
type activationStorageDTO struct {
	Body             policy.ActivationBody
	BodyHash         identity.MessageDigest
	Manifest         []byte
	Possession       []byte
	Authorization    []byte
	Before           policy.Head
	RootIdentityHash [32]byte
	CommandHash      identity.MessageDigest
	ProofHash        identity.MessageDigest
	Result           policy.ActivationResult
	CreatedAt        string
}

func encodeActivation(r policy.ActivationRecord) ([]byte, error) {
	if e := r.Validate(); e != nil {
		return nil, e
	}
	m, e := canonicalcbor.NewPolicyManifestCodec()
	if e != nil {
		return nil, e
	}
	c, e := canonicalcbor.New()
	if e != nil {
		return nil, e
	}
	w := activationStorageDTO{Body: r.Body, BodyHash: r.BodyHash, Before: r.Before, RootIdentityHash: r.RootIdentityHash, CommandHash: r.CommandHash, ProofHash: r.ProofHash, Result: r.Result, CreatedAt: r.CreatedAt.UTC().Format(businessTimeLayout)}
	w.Manifest, e = m.EncodeSignedManifest(r.Request.Signed)
	if e != nil {
		return nil, e
	}
	w.Authorization, e = c.EncodeSignedOwnerCommand(r.Request.Authorization)
	if e != nil {
		return nil, e
	}
	if r.Request.Possession != (identity.SignedAgentRequest{}) {
		w.Possession, e = c.EncodeSignedAgentRequest(r.Request.Possession)
		if e != nil {
			return nil, e
		}
	}
	b, e := json.Marshal(w)
	if e != nil || len(b) > 524288 {
		return nil, core.ErrInvalidArgument
	}
	return b, nil
}
func decodeActivation(raw []byte) (policy.ActivationRecord, error) {
	bad := func() (policy.ActivationRecord, error) { return policy.ActivationRecord{}, core.ErrStorageFailure }
	if len(raw) < 2 || len(raw) > 524288 {
		return bad()
	}
	var w activationStorageDTO
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&w) != nil {
		return bad()
	}
	m, e := canonicalcbor.NewPolicyManifestCodec()
	if e != nil {
		return bad()
	}
	c, e := canonicalcbor.New()
	if e != nil {
		return bad()
	}
	signed, e := m.DecodeSignedManifest(w.Manifest)
	if e != nil {
		return bad()
	}
	owner, e := c.DecodeSignedOwnerCommand(w.Authorization)
	if e != nil {
		return bad()
	}
	var proof identity.SignedAgentRequest
	if len(w.Possession) > 0 {
		proof, e = c.DecodeSignedAgentRequest(w.Possession)
		if e != nil {
			return bad()
		}
	}
	at, e := storedTime(w.CreatedAt)
	if e != nil {
		return bad()
	}
	r := policy.ActivationRecord{Body: w.Body, BodyHash: w.BodyHash, Request: policy.ActivationRequest{OperationID: w.Body.OperationID, Signed: signed, Possession: proof, Authorization: owner}, Before: w.Before, RootIdentityHash: w.RootIdentityHash, CommandHash: w.CommandHash, ProofHash: w.ProofHash, Result: w.Result, CreatedAt: at}
	canonical, e := encodeActivation(r)
	if e != nil || !bytes.Equal(canonical, raw) {
		return bad()
	}
	h, e := m.HashManifest(signed.Manifest)
	if e != nil || h != r.Body.ManifestHash {
		return bad()
	}
	return r, nil
}
func scanActivation(row rowScanner) (policy.ActivationRecord, error) {
	var ref core.OperationRef
	var version int64
	var hash, body []byte
	var raw string
	if e := row.Scan(&ref.Scope.InstanceID, &ref.Scope.WalletID, &ref.OperationID, &version, &hash, &body, &raw); e != nil {
		return policy.ActivationRecord{}, rowError(e)
	}
	if version <= 0 || len(hash) != 32 || len(body) != 32 {
		return policy.ActivationRecord{}, core.ErrStorageFailure
	}
	r, e := decodeActivation([]byte(raw))
	if e != nil {
		return policy.ActivationRecord{}, e
	}
	if r.Body.Ref() != ref || r.Result.PolicyVersion != core.StateVersion(version) || r.Body.ManifestHash != policy.ManifestHash(hash) || r.BodyHash != identity.MessageDigest(body) {
		return policy.ActivationRecord{}, core.ErrStorageFailure
	}
	return r, nil
}

const activationColumns = "instance_id,wallet_id,operation_id,policy_version,manifest_hash,body_hash,record_json"

func (r *policyRepository) GetActivation(ctx context.Context, ref core.OperationRef) (out policy.ActivationRecord, err error) {
	err = r.scope.use(ctx, func(c context.Context, tx *sql.Tx) error {
		if ref.Validate() != nil || ref.Scope.WalletID == "" {
			return core.ErrInvalidArgument
		}
		if e := credentialWallet(c, tx, core.WalletRef{InstanceID: ref.Scope.InstanceID, WalletID: ref.Scope.WalletID}); e != nil {
			return e
		}
		var e error
		out, e = scanActivation(tx.QueryRowContext(c, "SELECT "+activationColumns+" FROM main.policy_activation_records WHERE instance_id=? AND wallet_id=? AND operation_id=?", ref.Scope.InstanceID, ref.Scope.WalletID, ref.OperationID))
		if e == nil && out.Body.Ref() != ref {
			return core.ErrStorageFailure
		}
		return e
	})
	if err != nil {
		return policy.ActivationRecord{}, err
	}
	return out, nil
}

func (r *policyRepository) Activate(ctx context.Context, record policy.ActivationRecord) error {
	return r.scope.use(ctx, func(c context.Context, tx *sql.Tx) error {
		if e := record.Validate(); e != nil {
			return e
		}
		f := record.Request.Signed.Manifest.Fields()
		if e := credentialWallet(c, tx, f.Scope.Wallet); e != nil {
			return e
		}
		parent, e := requireInstance(c, tx, f.Scope.Wallet.InstanceID)
		if e != nil {
			return e
		}
		if parent.Environment != f.Scope.Environment {
			return core.ErrScopeMismatch
		}
		current, e := readCurrentPolicy(c, tx, f.Scope.Wallet)
		if e != nil && !errors.Is(e, core.ErrNotFound) {
			return e
		}
		head := policy.Head{Scope: f.Scope}
		if e == nil {
			head = current.Head()
			if current.RootIdentityHash != record.RootIdentityHash || record.CreatedAt.Before(current.CreatedAt) {
				return core.ErrVersionConflict
			}
		}
		if head != record.Before {
			return core.ErrVersionConflict
		}
		m, e := canonicalcbor.NewPolicyManifestCodec()
		if e != nil {
			return e
		}
		hash, e := m.HashManifest(record.Request.Signed.Manifest)
		if e != nil || hash != record.Body.ManifestHash {
			return core.ErrInvalidArgument
		}
		transition, e := policy.CheckVersion(head, record.Request.Signed.Manifest, hash)
		if e != nil {
			return e
		}
		if record.Result.Changed != (transition != policy.Unchanged) {
			return core.ErrInvalidArgument
		}
		if transition != policy.Unchanged {
			wire, e := m.EncodeSignedManifest(record.Request.Signed)
			if e != nil {
				return e
			}
			_, e = tx.ExecContext(c, "INSERT INTO main.policy_manifests("+policyColumns+",operation_kind) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)", f.Scope.Wallet.InstanceID, f.Scope.Wallet.WalletID, int64(f.PolicyVersion), hash[:], f.PreviousPolicyHash[:], f.Scope.Environment, f.Scope.KeyRef, record.RootIdentityHash[:], wire, record.Body.OperationID, record.CreatedAt.UTC().Format(businessTimeLayout), core.OperationAuthenticatedRequest)
			if e != nil {
				return insertError(e)
			}
			if head.Version == 0 {
				_, e = tx.ExecContext(c, "INSERT INTO main.policy_heads(instance_id,wallet_id,policy_version,manifest_hash) VALUES(?,?,?,?)", f.Scope.Wallet.InstanceID, f.Scope.Wallet.WalletID, int64(f.PolicyVersion), hash[:])
				if e != nil {
					return insertError(e)
				}
			} else {
				result, e := tx.ExecContext(c, "UPDATE main.policy_heads SET policy_version=?,manifest_hash=? WHERE instance_id=? AND wallet_id=? AND policy_version=? AND manifest_hash=?", int64(f.PolicyVersion), hash[:], f.Scope.Wallet.InstanceID, f.Scope.Wallet.WalletID, int64(head.Version), head.Hash[:])
				if e != nil {
					return e
				}
				if e = exactlyOne(result); e != nil {
					return e
				}
			}
		}
		raw, e := encodeActivation(record)
		if e != nil {
			return e
		}
		_, e = tx.ExecContext(c, "INSERT INTO main.policy_activation_records("+activationColumns+",operation_kind) VALUES(?,?,?,?,?,?,?,?)", f.Scope.Wallet.InstanceID, f.Scope.Wallet.WalletID, record.Body.OperationID, int64(f.PolicyVersion), hash[:], record.BodyHash[:], string(raw), core.OperationAuthenticatedRequest)
		if e != nil {
			return insertError(e)
		}
		return nil
	})
}
