package keyruntime

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	storagemodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/storage"
	keyports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/keys"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"time"
)

type passwordChanger struct{ r *KeyRuntime }

var _ keyports.PasswordChanger = passwordChanger{}

type passwordSnapshot struct {
	parent     storagemodel.InstanceMetadata
	wallet     storagemodel.WalletMetadata
	wrapped    secretmodel.WrappedKeyMaterial
	version    domaincore.StateVersion
	keyVersion secretmodel.DataKeyVersion
	scope      secretmodel.SecretScope
}

func readPasswordSnapshot(ctx context.Context, tx storageports.TxPorts, scope secretmodel.SecretScope) (passwordSnapshot, error) {
	s := passwordSnapshot{scope: scope}
	if scope.Kind == secretmodel.ScopeInstance {
		v, err := readInstanceKey(ctx, tx, scope.InstanceID, false)
		if err != nil {
			return passwordSnapshot{}, err
		}
		s.parent = v.parent
		s.wrapped = v.envelope.WrappedIDK
		s.version = v.version
		s.keyVersion = v.envelope.DataKeyVersion
	} else {
		v, err := readWalletKey(ctx, tx, domaincore.WalletRef{InstanceID: scope.InstanceID, WalletID: scope.WalletID}, false)
		if err != nil {
			return passwordSnapshot{}, err
		}
		s.parent = v.parent
		s.wallet = v.wallet
		s.wrapped = v.envelope.WrappedWDK
		s.version = v.version
		s.keyVersion = v.envelope.DataKeyVersion
	}
	return s, nil
}

func (s passwordSnapshot) canChange() error {
	if s.parent.State != domaincore.InstanceInitialized {
		return domaincore.ErrInvalidTransition
	}
	if s.scope.Kind == secretmodel.ScopeWallet {
		return s.wallet.ValidatePasswordChange()
	}
	return nil
}

func (s passwordSnapshot) wrapContext() secretmodel.KeyWrapContext {
	return secretmodel.KeyWrapContext{Scope: s.scope, Environment: s.parent.Environment, NodeRole: s.parent.NodeRole, DataKeyVersion: s.keyVersion, ProtectorID: secretmodel.ProtectorPassword}
}

// Local receipt fingerprint v1: public encrypted wrapper fields only. It does
// NOT hash passwords or provide a cheap offline password verifier.
func wrapperFingerprint(w secretmodel.WrappedKeyMaterial, version secretmodel.DataKeyVersion) [32]byte {
	b := []byte("walletd/password-change-wrapper/v1\x00")
	b = binary.BigEndian.AppendUint64(b, uint64(version))
	b = binary.BigEndian.AppendUint32(b, uint32(w.EnvelopeVersion))
	for _, v := range [][]byte{[]byte(w.ProtectorID), []byte(w.ProtectorKeyID), []byte(w.WrapAlgorithm), []byte(w.KDF), w.KDFParameters, w.Salt, w.Nonce, w.Ciphertext, w.ContextHash[:]} {
		b = binary.BigEndian.AppendUint32(b, uint32(len(v)))
		b = append(b, v...)
	}
	return sha256.Sum256(b)
}

func (p passwordChanger) ChangeInstancePassword(ctx context.Context, id domaincore.InstanceID, req secretmodel.PasswordChangeRequest) (secretmodel.PasswordChangeResult, error) {
	return p.change(ctx, instanceScope(id), req, 0, p.r.instances.store.WithinTransaction)
}

func (p passwordChanger) ChangeWalletPassword(ctx context.Context, ref domaincore.WalletRef, req secretmodel.PasswordChangeRequest) (secretmodel.PasswordChangeResult, error) {
	return p.change(ctx, walletScope(ref), req, 0, p.r.instances.store.WithinTransaction)
}

// ChangeAuthorizedWalletPassword lets the Owner replay transaction commit the
// prepared wrapper and its receipt together with the signed command evidence.
func (r *KeyRuntime) ChangeAuthorizedWalletPassword(ctx context.Context, ref domaincore.WalletRef, req secretmodel.PasswordChangeRequest, expected domaincore.StateVersion, commit func(context.Context, func(storageports.TxPorts) error) error) (secretmodel.PasswordChangeResult, error) {
	if expected == 0 || commit == nil {
		return secretmodel.PasswordChangeResult{}, domaincore.ErrInvalidArgument
	}
	return (passwordChanger{r}).change(ctx, walletScope(ref), req, expected, commit)
}

func (p passwordChanger) change(ctx context.Context, scope secretmodel.SecretScope, req secretmodel.PasswordChangeRequest, expected domaincore.StateVersion, commit func(context.Context, func(storageports.TxPorts) error) error) (result secretmodel.PasswordChangeResult, err error) {
	defer func() {
		err = keyServiceError(err)
		if err != nil {
			result = secretmodel.PasswordChangeResult{}
		}
	}()
	if err = p.r.checkScope(ctx, scope); err != nil {
		return result, err
	}
	if err = req.Validate(); err != nil {
		return result, err
	}
	ctx, cancel := context.WithTimeout(ctx, instanceKeyTimeout)
	defer cancel()
	work, err := p.r.cache.startWorkFor(ctx, scope, true)
	if err != nil {
		return result, err
	}
	defer p.r.cache.finishWork(work)
	ctx = work.ctx
	var before passwordSnapshot
	err = p.r.instances.store.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
		if _, e := tx.PasswordChanges().Get(tx.Context(), scope, req.OperationID); e == nil {
			return domaincore.ErrAlreadyExists
		} else if !errors.Is(e, domaincore.ErrNotFound) {
			return e
		}
		var e error
		before, e = readPasswordSnapshot(tx.Context(), tx, scope)
		return e
	})
	if err != nil {
		return result, err
	}
	if expected != 0 && before.version != expected {
		return result, domaincore.ErrVersionConflict
	}
	if err = before.canChange(); err != nil {
		return result, err
	}
	if uint64(before.version) >= domaincore.MaxVersion {
		return result, domaincore.ErrInvalidArgument
	}
	protector, err := selectKeyProtector(p.r.instances.protectors, before.wrapped.ProtectorID, req.OldPassword)
	if err != nil {
		return result, err
	}
	// Always authenticate against the stored wrapper. No cache lookup or lease.
	key, err := protector.UnwrapKey(ctx, before.wrapped, secretmodel.UnwrapKeyRequest{Password: req.OldPassword, Context: before.wrapContext()})
	defer key.Destroy()
	if err != nil {
		return result, err
	}
	if key.Len() != secretmodel.DataKeyBytes {
		return result, domaincore.ErrSecretCipher
	}
	if err = ctx.Err(); err != nil {
		return result, err
	}
	candidate, err := protector.WrapKey(ctx, key, secretmodel.WrapKeyRequest{Password: req.NewPassword, Context: before.wrapContext()})
	if err != nil {
		return result, err
	}
	if candidate.Validate() != nil || candidate.ContextHash != before.wrapped.ContextHash {
		return result, domaincore.ErrInvalidEnvelope
	}
	verified, err := protector.UnwrapKey(ctx, candidate, secretmodel.UnwrapKeyRequest{Password: req.NewPassword, Context: before.wrapContext()})
	defer verified.Destroy()
	if err != nil {
		return result, err
	}
	err = key.Use(func(a []byte) error {
		return verified.Use(func(b []byte) error {
			if len(a) != secretmodel.DataKeyBytes || len(b) != secretmodel.DataKeyBytes || subtle.ConstantTimeCompare(a, b) != 1 {
				return domaincore.ErrSecretAuthentication
			}
			return nil
		})
	})
	if err != nil {
		return result, err
	}
	// Plaintext is no longer needed once the candidate has been verified.
	key.Destroy()
	verified.Destroy()
	if err = ctx.Err(); err != nil {
		return result, err
	}
	oldHash := wrapperFingerprint(before.wrapped, before.keyVersion)
	newHash := wrapperFingerprint(candidate, before.keyVersion)
	activation, err := p.r.cache.freezeChange(ctx, &passwordActivation{scope: scope, id: req.OperationID, previous: before.version, oldHash: oldHash, newHash: newHash})
	writeStarted, finished := false, false
	if activation != nil {
		defer func() {
			p.r.cache.finishChange(activation, (!finished && writeStarted) || errors.Is(err, domaincore.ErrCommitUnknown))
		}()
	}
	if err != nil {
		return result, err
	}
	// Recheck the prepared source before revoking any existing grant.
	err = p.r.instances.store.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
		return validatePasswordSource(tx.Context(), tx, before, req.OperationID, oldHash)
	})
	if err != nil {
		return result, err
	}
	if err = p.r.cache.drainChange(ctx, activation); err != nil {
		return result, err
	}
	receipt := secretmodel.PasswordChangeRecord{Scope: scope, OperationID: req.OperationID, PreviousVersion: before.version, CredentialVersion: before.version + 1, DataKeyVersion: before.keyVersion, WrapperHash: newHash, CreatedAt: time.Now().UTC()}
	err = commit(ctx, func(tx storageports.TxPorts) error {
		if e := validatePasswordSource(tx.Context(), tx, before, req.OperationID, oldHash); e != nil {
			return e
		}
		var e error
		writeStarted = true
		var v domaincore.StateVersion
		if scope.Kind == secretmodel.ScopeInstance {
			v, e = tx.InstanceKeys().Put(tx.Context(), scope.InstanceID, &before.version, secretmodel.InstanceKeyEnvelope{InstanceID: scope.InstanceID, DataKeyVersion: before.keyVersion, WrappedIDK: candidate})
		} else {
			ref := domaincore.WalletRef{InstanceID: scope.InstanceID, WalletID: scope.WalletID}
			v, e = tx.WalletKeys().Put(tx.Context(), ref, &before.version, secretmodel.WalletKeyEnvelope{Ref: ref, DataKeyVersion: before.keyVersion, WrappedWDK: candidate})
		}
		if e != nil {
			return e
		}
		if v != receipt.CredentialVersion {
			return domaincore.ErrStorageFailure
		}
		return tx.PasswordChanges().Create(tx.Context(), receipt)
	})
	finished = true
	if err != nil {
		return result, err
	}
	// COMMIT is known successful. Do not relabel it canceled if ctx expires now.
	return secretmodel.PasswordChangeResult{OperationID: req.OperationID, Applied: true, CredentialVersion: receipt.CredentialVersion, DataKeyVersion: before.keyVersion}, nil
}

func (p passwordChanger) Resolve(ctx context.Context, scope secretmodel.SecretScope, id domaincore.OperationID) (result secretmodel.PasswordChangeResult, err error) {
	defer func() {
		err = keyServiceError(err)
		if err != nil {
			result = secretmodel.PasswordChangeResult{}
		}
	}()
	if err = p.r.checkScope(ctx, scope); err != nil {
		return result, err
	}
	if !id.Valid() {
		return result, domaincore.ErrInvalidArgument
	}
	work, err := p.r.cache.startWork(ctx)
	if err != nil {
		return result, err
	}
	defer p.r.cache.finishWork(work)
	activation, err := p.r.cache.changeToResolve(scope, id)
	if err != nil {
		return result, err
	}
	err = p.r.instances.store.WithinTransaction(work.ctx, func(tx storageports.TxPorts) error {
		record, e := tx.PasswordChanges().Get(tx.Context(), scope, id)
		if errors.Is(e, domaincore.ErrNotFound) {
			if activation == nil {
				return e
			}
			current, e := readPasswordSnapshot(tx.Context(), tx, scope)
			if e != nil {
				return e
			}
			if current.version != activation.previous || wrapperFingerprint(current.wrapped, current.keyVersion) != activation.oldHash {
				return domaincore.ErrVersionConflict
			}
			result = secretmodel.PasswordChangeResult{OperationID: id, Applied: false, CredentialVersion: current.version, DataKeyVersion: current.keyVersion}
			return nil
		}
		if e != nil {
			return e
		}
		if activation != nil && (record.PreviousVersion != activation.previous || record.WrapperHash != activation.newHash) {
			return domaincore.ErrStorageFailure
		}
		current, e := readPasswordSnapshot(tx.Context(), tx, scope)
		if e != nil {
			return e
		}
		if current.version < record.CredentialVersion {
			return domaincore.ErrStorageFailure
		}
		if current.version == record.CredentialVersion && (current.keyVersion != record.DataKeyVersion || wrapperFingerprint(current.wrapped, current.keyVersion) != record.WrapperHash) {
			return domaincore.ErrStorageFailure
		}
		result = secretmodel.PasswordChangeResult{OperationID: id, Applied: true, CredentialVersion: record.CredentialVersion, DataKeyVersion: record.DataKeyVersion}
		return nil
	})
	if err != nil {
		return result, err
	}
	if activation != nil {
		p.r.cache.finishChange(activation, false)
	}
	return result, nil
}

func validatePasswordSource(ctx context.Context, tx storageports.TxPorts, before passwordSnapshot, id domaincore.OperationID, oldHash [32]byte) error {
	if _, e := tx.PasswordChanges().Get(ctx, before.scope, id); e == nil {
		return domaincore.ErrAlreadyExists
	} else if !errors.Is(e, domaincore.ErrNotFound) {
		return e
	}
	current, e := readPasswordSnapshot(ctx, tx, before.scope)
	if e != nil {
		return e
	}
	if e = current.canChange(); e != nil {
		return e
	}
	if current.version != before.version || current.parent.Version != before.parent.Version || current.wallet.Version != before.wallet.Version || wrapperFingerprint(current.wrapped, current.keyVersion) != oldHash {
		return domaincore.ErrVersionConflict
	}
	return nil
}
