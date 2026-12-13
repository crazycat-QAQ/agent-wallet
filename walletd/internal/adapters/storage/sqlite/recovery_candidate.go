//go:build linux || darwin

package sqlite

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
)

// Private persistence encoding. Only ciphertext fields and public origin are serialized.
type recoveryCipher secret.EncryptedSecretEnvelope
type recoveryWrap secret.WrappedKeyMaterial
type hdDiskCandidate struct {
	Version uint32
	Source  wallet.LocalHDBackupMetadata
	Root    wallet.LocalHDRootRecord
	Wrapped recoveryWrap
	Blobs   []recoveryCipher
}

func (s *recoveryStore) PutHD(ctx context.Context, op core.OperationID, v wallet.LocalHDRestoreCandidate) error {
	if v.Validate() != nil || op != v.Root.Creation.CreationID {
		return core.ErrRecoveryPackageInvalid
	}
	ref := v.Root.Creation.Binding.Ref
	d := hdDiskCandidate{Version: 1, Source: v.Source, Root: v.Root, Wrapped: recoveryWrap(v.WalletKey.WrappedWDK)}
	for _, blob := range v.Secrets {
		d.Blobs = append(d.Blobs, recoveryCipher(blob.Envelope))
	}
	raw, e := json.Marshal(d)
	if e != nil {
		return e
	}
	return s.scope.use(ctx, func(c context.Context, tx *sql.Tx) error {
		id := hex.EncodeToString(v.PackageHash[:])
		meta, e := readRecoveryMetadata(c, tx, ref, id)
		if e != nil {
			return e
		}
		if meta.Identity.HD != v.Source.Identity {
			return core.ErrScopeMismatch
		}
		_, e = tx.ExecContext(c, "INSERT INTO recovery_candidates(instance_id,wallet_id,operation_id,package_id,candidate) VALUES(?,?,?,?,?)", ref.InstanceID, ref.WalletID, op, id, raw)
		return insertError(e)
	})
}
func (s *recoveryStore) HD(ctx context.Context, ref core.WalletRef, op core.OperationID) (v wallet.LocalHDRestoreCandidate, err error) {
	err = s.scope.use(ctx, func(c context.Context, tx *sql.Tx) error {
		var id string
		var raw []byte
		e := tx.QueryRowContext(c, "SELECT package_id,candidate FROM recovery_candidates WHERE instance_id=? AND wallet_id=? AND operation_id=?", ref.InstanceID, ref.WalletID, op).Scan(&id, &raw)
		if e != nil {
			return rowError(e)
		}
		meta, e := readRecoveryMetadata(c, tx, ref, id)
		if e != nil {
			return e
		}
		var d hdDiskCandidate
		if json.Unmarshal(raw, &d) != nil || d.Version != 1 || d.Source.Identity != meta.Identity.HD || d.Root.Creation.CreationID != op {
			return core.ErrRecoveryPackageInvalid
		}
		h, e := hex.DecodeString(id)
		if e != nil || len(h) != 32 {
			return core.ErrRecoveryPackageInvalid
		}
		copy(v.PackageHash[:], h)
		v.Source = d.Source
		v.Root = d.Root
		v.Parent, e = requireInstance(c, tx, ref.InstanceID)
		if e != nil {
			return e
		}
		v.WalletKey = secret.WalletKeyEnvelope{Ref: ref, DataKeyVersion: d.Root.DataKeyVersion, WrappedWDK: secret.WrappedKeyMaterial(d.Wrapped)}
		types := []secret.SecretType{secret.SecretSeed, secret.SecretMnemonic}
		if d.Root.HasPassphrase {
			types = append(types, secret.SecretBIP39Passphrase)
		}
		if len(types) != len(d.Blobs) {
			return core.ErrRecoveryPackageInvalid
		}
		for i, b := range d.Blobs {
			aad, e := d.Root.AAD(v.Parent, types[i])
			if e != nil {
				return e
			}
			v.Secrets = append(v.Secrets, wallet.LocalHDRecoverySecret{AAD: aad, Envelope: secret.EncryptedSecretEnvelope(b)})
		}
		return v.Validate()
	})
	if err != nil {
		return wallet.LocalHDRestoreCandidate{}, err
	}
	return
}
