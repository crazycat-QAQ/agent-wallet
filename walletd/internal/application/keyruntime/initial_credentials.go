package keyruntime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	storagemodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/storage"
	keyports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/keys"
	protocolports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

// InitialCredentials bridges the existing v5 identity into versioned credentials.
// Startup may run Ensure before registering authenticated routes. Its trust
// source is protected, previously verified init history, not caller public keys.
type InitialCredentials struct {
	store      storageports.UnitOfWork
	codec      protocolports.InstanceInitIntentCodec
	signatures protocolports.IdentitySignatures
}

var _ keyports.InitialCredentialRegistrar = (*InitialCredentials)(nil)

func NewInitialCredentialRegistrar(store storageports.UnitOfWork, codec protocolports.InstanceInitIntentCodec, signatures protocolports.IdentitySignatures) (*InitialCredentials, error) {
	if store == nil || codec == nil || signatures == nil {
		return nil, domaincore.ErrInvalidArgument
	}
	return &InitialCredentials{store, codec, signatures}, nil
}

func (s *InitialCredentials) Ensure(ctx context.Context, id domaincore.InstanceID) (err error) {
	defer func() { err = keyServiceError(err) }()
	if s == nil || ctx == nil || !id.Valid() {
		return domaincore.ErrInvalidArgument
	}
	ctx, cancel := context.WithTimeout(ctx, instanceKeyTimeout)
	defer cancel()
	return s.store.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
		v, e := readIdentityCheckpoint(tx.Context(), tx, id, s.codec, s.signatures)
		if e != nil {
			return e
		}
		if v.progress.parent.State != domaincore.InstanceInitialized {
			return domaincore.ErrInvalidTransition
		}
		return ensureInitialCredentials(tx.Context(), tx, v)
	})
}

func credentialBootstrapRef(id domaincore.InstanceID) storagemodel.IdempotencyRef {
	return storagemodel.IdempotencyRef{Scope: domaincore.OperationScope{InstanceID: id}, CallerID: "identity-credential-bootstrap", Kind: domaincore.OperationInstanceInit, Key: "initial-credentials-v1"}
}

func credentialBootstrapRecord(v identityCheckpoint) storagemodel.IdempotencyRecord {
	h := sha256.New()
	h.Write([]byte("walletd/initial-credential-registry/v1\x00"))
	h.Write(v.binding.BodyHash[:])
	h.Write(v.binding.Intent.OwnerPublicKey[:])
	h.Write(v.identity.DevicePublicKey[:])
	h.Write(v.identity.AuditPublicKey[:])
	h.Write(v.identity.OwnerCommandHash[:])
	var hash [32]byte
	copy(hash[:], h.Sum(nil))
	return storagemodel.IdempotencyRecord{Ref: credentialBootstrapRef(v.progress.parent.ID), BodyHash: hash, OperationID: v.identity.OperationID, CreatedAt: v.identity.CreatedAt}
}

func initialCredentialRecords(v identityCheckpoint) (identitymodel.OwnerCredential, identitymodel.DeviceCredential) {
	record := domaincore.RecordVersion{Version: 1, CreatedAt: v.identity.CreatedAt, UpdatedAt: v.identity.CreatedAt}
	owner := identitymodel.OwnerCredential{Ref: identitymodel.OwnerCredentialRef{InstanceID: v.progress.parent.ID, CredentialVersion: 1}, Key: identitymodel.CredentialKey{PublicKey: v.binding.Intent.OwnerPublicKey, KeyID: identitymodel.IdentityKeyID(v.binding.Intent.OwnerPublicKey)}, Status: identitymodel.CredentialActive, RecordVersion: record}
	device := identitymodel.DeviceCredential{Ref: identitymodel.DeviceCredentialRef{DeviceSubjectRef: identitymodel.DeviceSubjectRef{InstanceID: v.progress.parent.ID, DeviceID: hex.EncodeToString(v.identity.DeviceKeyID[:])}, CredentialVersion: 1}, SubjectInstanceID: v.progress.parent.ID, NodeRole: v.progress.parent.NodeRole, Key: identitymodel.CredentialKey{PublicKey: v.identity.DevicePublicKey, KeyID: v.identity.DeviceKeyID}, Status: identitymodel.CredentialActive, SecretRef: v.identity.DeviceSecret(), SecretVersion: 1, RecordVersion: record}
	return owner, device
}

// Marker plus immutable generation-1 data are the reconciliation evidence.
// Mutable status/CAS may differ; never overwrite them while checking bootstrap.
func inspectInitialCredentials(ctx context.Context, tx storageports.TxPorts, v identityCheckpoint) (owner identitymodel.OwnerCredential, device identitymodel.DeviceCredential, present bool, err error) {
	expectedOwner, expectedDevice := initialCredentialRecords(v)
	marker, e := tx.Idempotency().Get(ctx, credentialBootstrapRef(v.progress.parent.ID))
	if e != nil && !errors.Is(e, domaincore.ErrNotFound) {
		return owner, device, false, e
	}
	markerExists := e == nil
	owner, ownerErr := tx.Identity().GetOwner(ctx, expectedOwner.Ref)
	device, deviceErr := tx.Identity().GetDevice(ctx, expectedDevice.Ref)
	if !markerExists {
		if errors.Is(ownerErr, domaincore.ErrNotFound) && errors.Is(deviceErr, domaincore.ErrNotFound) {
			return identitymodel.OwnerCredential{}, identitymodel.DeviceCredential{}, false, nil
		}
		if ownerErr != nil && !errors.Is(ownerErr, domaincore.ErrNotFound) {
			return identitymodel.OwnerCredential{}, identitymodel.DeviceCredential{}, false, ownerErr
		}
		if deviceErr != nil && !errors.Is(deviceErr, domaincore.ErrNotFound) {
			return identitymodel.OwnerCredential{}, identitymodel.DeviceCredential{}, false, deviceErr
		}
		return identitymodel.OwnerCredential{}, identitymodel.DeviceCredential{}, false, domaincore.ErrStorageFailure
	}
	expected := credentialBootstrapRecord(v)
	if marker.Ref != expected.Ref || marker.BodyHash != expected.BodyHash || marker.OperationID != expected.OperationID || !marker.CreatedAt.Equal(expected.CreatedAt) || ownerErr != nil || deviceErr != nil {
		return identitymodel.OwnerCredential{}, identitymodel.DeviceCredential{}, false, domaincore.ErrStorageFailure
	}
	if owner.Ref != expectedOwner.Ref || owner.Key != expectedOwner.Key || !owner.CreatedAt.Equal(expectedOwner.CreatedAt) || device.Ref != expectedDevice.Ref || device.SubjectInstanceID != expectedDevice.SubjectInstanceID || device.NodeRole != expectedDevice.NodeRole || device.Key != expectedDevice.Key || device.SecretRef != expectedDevice.SecretRef || device.SecretVersion != expectedDevice.SecretVersion || !device.CreatedAt.Equal(expectedDevice.CreatedAt) {
		return identitymodel.OwnerCredential{}, identitymodel.DeviceCredential{}, false, domaincore.ErrStorageFailure
	}
	return owner, device, true, nil
}

func ensureInitialCredentials(ctx context.Context, tx storageports.TxPorts, v identityCheckpoint) error {
	_, _, present, err := inspectInitialCredentials(ctx, tx, v)
	if err != nil {
		return err
	}
	if present {
		return nil
	}
	if v.progress.parent.OwnerPublicKeyVersion != 1 {
		return domaincore.ErrInvalidTransition
	}
	owner, device := initialCredentialRecords(v)
	if err = tx.Identity().CreateOwner(ctx, owner); err != nil {
		return err
	}
	if err = tx.Identity().CreateDevice(ctx, device); err != nil {
		return err
	}
	marker := credentialBootstrapRecord(v)
	saved, err := tx.Idempotency().CreateOrGet(ctx, marker)
	if err != nil {
		return err
	}
	if saved.OperationID != marker.OperationID {
		return domaincore.ErrStorageFailure
	}
	return nil
}

func attachInitialCredentials(ctx context.Context, tx storageports.TxPorts, v *identityCheckpoint, allowLegacy bool) error {
	owner, device, present, err := inspectInitialCredentials(ctx, tx, *v)
	if err != nil {
		return err
	}
	if !present {
		if allowLegacy {
			return nil
		}
		return domaincore.ErrIdentityUnavailable
	}
	if owner.Status != identitymodel.CredentialActive || device.Status != identitymodel.CredentialActive || uint64(owner.Ref.CredentialVersion) != v.progress.parent.OwnerPublicKeyVersion {
		return domaincore.ErrInvalidLease
	}
	activeOwner, err := tx.Identity().GetActiveOwner(ctx, v.progress.parent.ID)
	if err != nil {
		return err
	}
	activeDevice, err := tx.Identity().GetActiveDevice(ctx, device.Ref.DeviceSubjectRef)
	if err != nil {
		return err
	}
	if activeOwner.Ref != owner.Ref || activeDevice.Ref != device.Ref {
		return domaincore.ErrInvalidLease
	}
	v.ownerCredential, v.deviceCredential = owner, device
	return nil
}
