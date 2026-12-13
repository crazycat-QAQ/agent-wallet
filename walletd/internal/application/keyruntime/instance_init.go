package keyruntime

import (
	"context"
	"crypto/subtle"
	"errors"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	storagemodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/storage"
	cryptoports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/crypto"
	keyports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/keys"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"sync"
	"time"
)

const initCallerID = "instance-initializer"

const initIdempotencyKey = "prepare-idk-v1"

type InstanceInitialization struct {
	store      storageports.UnitOfWork
	entropy    cryptoports.EntropySource
	protectors cryptoports.KeyProtectorRegistry
	gate       sync.Mutex
	now        func() time.Time
}

var _ keyports.InstanceInitializer = (*InstanceInitialization)(nil)

func NewInstanceInitializer(store storageports.UnitOfWork, entropy cryptoports.EntropySource, protectors cryptoports.KeyProtectorRegistry) (*InstanceInitialization, error) {
	if store == nil || entropy == nil || protectors == nil {
		return nil, domaincore.ErrInvalidArgument
	}
	return &InstanceInitialization{store: store, entropy: entropy, protectors: protectors, now: time.Now}, nil
}

func initRef(id domaincore.InstanceID) storagemodel.IdempotencyRef {
	return storagemodel.IdempotencyRef{Scope: domaincore.OperationScope{InstanceID: id}, CallerID: initCallerID, Kind: domaincore.OperationInstanceInit, Key: initIdempotencyKey}
}

func (s *InstanceInitialization) ready(ctx context.Context) error {
	if ctx == nil || s == nil || s.store == nil || s.entropy == nil || s.protectors == nil || s.now == nil {
		return domaincore.ErrInvalidArgument
	}
	return ctx.Err()
}

type initProgress struct {
	parent      storagemodel.InstanceMetadata
	idempotency storagemodel.IdempotencyRecord
	operation   storagemodel.OperationRecord
	envelope    secretmodel.InstanceKeyEnvelope
	keyVersion  domaincore.StateVersion
}

func (p initProgress) result() identitymodel.InstanceInitResult {
	return identitymodel.InstanceInitResult{InstanceID: p.parent.ID, OperationID: p.operation.Ref.OperationID, InstanceState: p.parent.State, OperationState: p.operation.State, KeyPrepared: p.keyVersion != 0, DataKeyVersion: p.envelope.DataKeyVersion, CredentialVersion: p.keyVersion}
}

func readInitProgress(ctx context.Context, tx storageports.TxPorts, id domaincore.InstanceID) (initProgress, error) {
	var p initProgress
	parent, err := tx.Instances().Get(ctx, id)
	if err != nil {
		return p, err
	}
	if parent.ID != id || parent.Validate() != nil {
		return p, domaincore.ErrStorageFailure
	}
	idem, err := tx.Idempotency().Get(ctx, initRef(id))
	if err != nil {
		return p, err
	}
	params := identitymodel.InstanceInitParameters{InstanceID: id, NodeRole: parent.NodeRole, Environment: parent.Environment}
	hash, err := params.BindingHash()
	if err != nil || idem.Ref != initRef(id) || idem.BodyHash != hash {
		return p, domaincore.ErrStorageFailure
	}
	op, err := tx.Operations().Get(ctx, domaincore.OperationRef{Scope: domaincore.OperationScope{InstanceID: id}, OperationID: idem.OperationID})
	if err != nil {
		return p, err
	}
	if idem.ValidateOperation(op) != nil || op.Kind != domaincore.OperationInstanceInit {
		return p, domaincore.ErrStorageFailure
	}
	e, v, err := tx.InstanceKeys().Get(ctx, id)
	if err != nil && !errors.Is(err, domaincore.ErrNotFound) {
		return p, err
	}
	present := err == nil
	if !present {
		e = secretmodel.InstanceKeyEnvelope{}
		v = 0
	}
	if present && (v == 0 || uint64(v) > domaincore.MaxVersion || checkInstanceEnvelope(parent, e) != nil) {
		return p, domaincore.ErrStorageFailure
	}
	switch op.State {
	case domaincore.OperationPending:
		if parent.State != domaincore.InstanceUninitialized || parent.OwnerPublicKeyVersion != 0 || present {
			return p, domaincore.ErrStorageFailure
		}
	case domaincore.OperationRunning:
		if parent.State != domaincore.InstanceUninitialized || !present {
			return p, domaincore.ErrStorageFailure
		}
	case domaincore.OperationSucceeded:
		if parent.State != domaincore.InstanceInitialized || !present {
			return p, domaincore.ErrStorageFailure
		}
	case domaincore.OperationRecoveryRequired, domaincore.OperationFailed:
		// Report progress, but Prepare must not resume another stage's recovery.
	default:
		return p, domaincore.ErrStorageFailure
	}
	if parent.State == domaincore.InstanceUninitialized && present && (v != 1 || e.DataKeyVersion != 1) {
		return p, domaincore.ErrStorageFailure
	}
	p = initProgress{parent: parent, idempotency: idem, operation: op, envelope: e.Clone(), keyVersion: v}
	return p, nil
}

func (s *InstanceInitialization) Inspect(ctx context.Context, id domaincore.InstanceID) (identitymodel.InstanceInitResult, error) {
	if err := s.ready(ctx); err != nil {
		return identitymodel.InstanceInitResult{}, err
	}
	if !id.Valid() {
		return identitymodel.InstanceInitResult{}, domaincore.ErrInvalidArgument
	}
	ctx, cancel := context.WithTimeout(ctx, instanceKeyTimeout)
	defer cancel()
	var p initProgress
	err := s.store.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
		var err error
		p, err = readInitProgress(tx.Context(), tx, id)
		return err
	})
	if err != nil {
		return identitymodel.InstanceInitResult{}, keyServiceError(err)
	}
	return p.result(), nil
}

func (s *InstanceInitialization) claim(ctx context.Context, req identitymodel.InstanceInitRequest) (initProgress, error) {
	var progress initProgress
	hash, err := req.InstanceInitParameters.BindingHash()
	if err != nil {
		return progress, err
	}
	err = s.store.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
		parent, e := tx.Instances().Get(tx.Context(), req.InstanceID)
		if e == nil {
			// Never adopt untracked metadata/keys from another initialization.
			existing, e := readInitProgress(tx.Context(), tx, req.InstanceID)
			if errors.Is(e, domaincore.ErrNotFound) {
				return domaincore.ErrAlreadyExists
			}
			if e != nil {
				return e
			}
			if existing.idempotency.BodyHash != hash {
				return domaincore.ErrIdempotencyConflict
			}
			progress = existing
			return nil
		}
		if !errors.Is(e, domaincore.ErrNotFound) {
			return e
		}
		now := s.now().UTC()
		parent = storagemodel.InstanceMetadata{ID: req.InstanceID, NodeRole: req.NodeRole, Environment: req.Environment, State: domaincore.InstanceUninitialized, RecordVersion: domaincore.RecordVersion{Version: 1, CreatedAt: now, UpdatedAt: now}}
		if e = tx.Instances().Create(tx.Context(), parent); e != nil {
			return e
		}
		op := storagemodel.OperationRecord{Ref: domaincore.OperationRef{Scope: domaincore.OperationScope{InstanceID: req.InstanceID}, OperationID: req.OperationID}, Kind: domaincore.OperationInstanceInit, State: domaincore.OperationPending, RecordVersion: domaincore.RecordVersion{Version: 1, CreatedAt: now, UpdatedAt: now}}
		idem := storagemodel.IdempotencyRecord{Ref: initRef(req.InstanceID), BodyHash: hash, OperationID: req.OperationID, CreatedAt: now}
		saved, e := tx.Idempotency().CreateOrGet(tx.Context(), idem)
		if e != nil {
			return e
		}
		if saved.OperationID != op.Ref.OperationID {
			return domaincore.ErrStorageFailure
		}
		if e = tx.Operations().Create(tx.Context(), op); e != nil {
			return e
		}
		var err error
		progress, err = readInitProgress(tx.Context(), tx, req.InstanceID)
		return err
	})
	if err != nil {
		return initProgress{}, err
	}
	return progress, nil
}

func (s *InstanceInitialization) Prepare(ctx context.Context, req identitymodel.InstanceInitRequest) (result identitymodel.InstanceInitResult, err error) {
	defer func() {
		err = keyServiceError(err)
		if err != nil {
			result = identitymodel.InstanceInitResult{}
		}
	}()
	if err = s.ready(ctx); err != nil {
		return result, err
	}
	if err = req.Validate(); err != nil {
		return result, err
	}
	if !s.gate.TryLock() {
		return result, domaincore.ErrTransactionInUse
	}
	defer s.gate.Unlock()
	ctx, cancel := context.WithTimeout(ctx, instanceKeyTimeout)
	defer cancel()
	protector, err := selectKeyProtector(s.protectors, secretmodel.ProtectorPassword, req.Password)
	if err != nil {
		return result, err
	}
	before, err := s.claim(ctx, req)
	if err != nil {
		return result, err
	}
	if before.parent.State != domaincore.InstanceUninitialized {
		return result, domaincore.ErrAlreadyExists
	}
	if before.operation.State == domaincore.OperationRunning {
		// Replays authenticate the EXISTING wrapper, without new entropy/wrap.
		key, e := protector.UnwrapKey(ctx, before.envelope.WrappedIDK, secretmodel.UnwrapKeyRequest{Password: req.Password, Context: wrapContext(before.parent, before.envelope.DataKeyVersion, secretmodel.ProtectorPassword)})
		defer key.Destroy()
		if e != nil {
			return result, e
		}
		if key.Len() != secretmodel.DataKeyBytes {
			return result, domaincore.ErrSecretCipher
		}
		key.Destroy()
		var current initProgress
		err = s.store.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
			var e error
			current, e = readInitProgress(tx.Context(), tx, req.InstanceID)
			if e != nil {
				return e
			}
			return sameInitCheckpoint(before, current)
		})
		if err != nil {
			return result, err
		}
		return current.result(), nil
	}
	if before.operation.State != domaincore.OperationPending {
		return result, domaincore.ErrInvalidTransition
	}
	key, err := generateDataKey(ctx, s.entropy)
	if err != nil {
		return result, err
	}
	defer key.Destroy()
	wrapped, err := protector.WrapKey(ctx, key, secretmodel.WrapKeyRequest{Password: req.Password, Context: wrapContext(before.parent, 1, secretmodel.ProtectorPassword)})
	if err != nil {
		return result, err
	}
	envelope := secretmodel.InstanceKeyEnvelope{InstanceID: req.InstanceID, DataKeyVersion: 1, WrappedIDK: wrapped.Clone()}
	if err = checkInstanceEnvelope(before.parent, envelope); err != nil {
		return result, err
	}
	verified, err := protector.UnwrapKey(ctx, wrapped, secretmodel.UnwrapKeyRequest{Password: req.Password, Context: wrapContext(before.parent, 1, secretmodel.ProtectorPassword)})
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
	key.Destroy()
	verified.Destroy()
	if err = ctx.Err(); err != nil {
		return result, err
	}
	var after initProgress
	err = s.store.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
		current, e := readInitProgress(tx.Context(), tx, req.InstanceID)
		if e != nil {
			return e
		}
		if e = sameInitCheckpoint(before, current); e != nil {
			return e
		}
		if current.operation.State != domaincore.OperationPending || current.keyVersion != 0 {
			return domaincore.ErrVersionConflict
		}
		v, e := tx.InstanceKeys().Put(tx.Context(), req.InstanceID, nil, envelope)
		if e != nil {
			return e
		}
		if v != 1 {
			return domaincore.ErrStorageFailure
		}
		next := current.operation
		expected := next.Version
		next.Version++
		next.State = domaincore.OperationRunning
		next.UpdatedAt = s.now().UTC()
		if next.UpdatedAt.Before(current.operation.UpdatedAt) {
			next.UpdatedAt = current.operation.UpdatedAt
		}
		if e = tx.Operations().CompareAndSet(tx.Context(), expected, next); e != nil {
			return e
		}
		after, e = readInitProgress(tx.Context(), tx, req.InstanceID)
		return e
	})
	if err != nil {
		return result, err
	}
	return after.result(), nil
}

func sameInitCheckpoint(a, b initProgress) error {
	av, bv := a.parent.RecordVersion, b.parent.RecordVersion
	a.parent.RecordVersion = domaincore.RecordVersion{}
	b.parent.RecordVersion = domaincore.RecordVersion{}
	if a.parent != b.parent || !sameRecordVersion(av, bv) || a.idempotency.Ref != b.idempotency.Ref || a.idempotency.BodyHash != b.idempotency.BodyHash || a.idempotency.OperationID != b.idempotency.OperationID || !a.idempotency.CreatedAt.Equal(b.idempotency.CreatedAt) || a.operation.Ref != b.operation.Ref || !sameRecordVersion(a.operation.RecordVersion, b.operation.RecordVersion) || a.operation.State != b.operation.State || a.keyVersion != b.keyVersion {
		return domaincore.ErrVersionConflict
	}
	if a.keyVersion != 0 && wrapperFingerprint(a.envelope.WrappedIDK, a.envelope.DataKeyVersion) != wrapperFingerprint(b.envelope.WrappedIDK, b.envelope.DataKeyVersion) {
		return domaincore.ErrVersionConflict
	}
	return nil
}

func sameRecordVersion(a, b domaincore.RecordVersion) bool {
	return a.Version == b.Version && a.CreatedAt.Equal(b.CreatedAt) && a.UpdatedAt.Equal(b.UpdatedAt)
}
