package keyruntime

import (
	"context"
	requestauth "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/auth"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	protocolports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

// Reconstruct current Owner/Device trust from the immutable init receipt and
// committed, signed transitions. Merely inserting generation 2 in a repository
// does not make an identity runtime ready to use it.
func attachActiveCredentials(ctx context.Context, tx storageports.TxPorts, v *identityCheckpoint, allowLegacy bool, codec protocolports.CanonicalCodec, bodies protocolports.CredentialRotationCodec, signatures protocolports.IdentitySignatures, deviceSignatures protocolports.DeviceRotationSignatures) error {
	initialOwner, initialDevice, present, e := inspectInitialCredentials(ctx, tx, *v)
	if e != nil {
		return e
	}
	if !present {
		if allowLegacy && v.progress.parent.OwnerPublicKeyVersion == 1 {
			return nil
		}
		return domaincore.ErrIdentityUnavailable
	}
	owner, e := tx.Identity().GetActiveOwner(ctx, v.progress.parent.ID)
	if e != nil {
		return e
	}
	device, e := tx.Identity().GetActiveDevice(ctx, initialDevice.Ref.DeviceSubjectRef)
	if e != nil {
		return e
	}
	if owner.Validate() != nil || device.Validate() != nil || owner.Status != identitymodel.CredentialActive || device.Status != identitymodel.CredentialActive || uint64(owner.Ref.CredentialVersion) != v.progress.parent.OwnerPublicKeyVersion || device.SubjectInstanceID != v.progress.parent.ID || device.NodeRole != v.progress.parent.NodeRole {
		return domaincore.ErrInvalidLease
	}
	owners := map[identitymodel.CredentialVersion]identitymodel.IdentityPublicKey{1: initialOwner.Key.PublicKey}
	previousOwner := initialOwner
	for generation := identitymodel.CredentialVersion(2); generation <= owner.Ref.CredentialVersion; generation++ {
		if codec == nil || bodies == nil {
			return domaincore.ErrIdentityUnavailable
		}
		r, e := tx.Rotations().GetByCredential(ctx, identitymodel.ReplaySubject{InstanceID: owner.Ref.InstanceID, Kind: identitymodel.PrincipalOwner, PrincipalID: string(owner.Ref.InstanceID), CredentialVersion: generation})
		if e != nil {
			return e
		}
		if e = requestauth.VerifyCommittedRotation(ctx, tx, r, previousOwner.Key.PublicKey, codec, bodies, signatures, deviceSignatures); e != nil {
			return e
		}
		next, e := tx.Identity().GetOwner(ctx, identitymodel.OwnerCredentialRef{InstanceID: owner.Ref.InstanceID, CredentialVersion: generation})
		if e != nil {
			return e
		}
		if r.PreviousVersion() != previousOwner.Ref.CredentialVersion || previousOwner.Status != identitymodel.CredentialRevoked || previousOwner.Version != r.PreviousRecordVersion()+1 || r.PublicKey != next.Key.PublicKey || r.KeyID != next.Key.KeyID || !r.CreatedAt.Equal(next.CreatedAt) {
			return domaincore.ErrInvalidLease
		}
		for _, key := range owners {
			if key == next.Key.PublicKey {
				return domaincore.ErrInvalidLease
			}
		}
		owners[generation] = next.Key.PublicKey
		previousOwner = next
	}
	if previousOwner.Ref != owner.Ref || previousOwner.Key != owner.Key {
		return domaincore.ErrInvalidLease
	}
	previousDevice := initialDevice
	for generation := identitymodel.CredentialVersion(2); generation <= device.Ref.CredentialVersion; generation++ {
		if codec == nil || bodies == nil || deviceSignatures == nil {
			return domaincore.ErrIdentityUnavailable
		}
		r, e := tx.Rotations().GetByCredential(ctx, identitymodel.ReplaySubject{InstanceID: device.Ref.InstanceID, Kind: identitymodel.PrincipalDevice, PrincipalID: device.Ref.DeviceID, CredentialVersion: generation})
		if e != nil {
			return e
		}
		ownerKey, ok := owners[identitymodel.CredentialVersion(r.Authorization.Message.Header.CredentialVersion)]
		if !ok {
			return domaincore.ErrInvalidLease
		}
		if e = requestauth.VerifyCommittedRotation(ctx, tx, r, ownerKey, codec, bodies, signatures, deviceSignatures); e != nil {
			return e
		}
		next, e := tx.Identity().GetDevice(ctx, identitymodel.DeviceCredentialRef{DeviceSubjectRef: device.Ref.DeviceSubjectRef, CredentialVersion: generation})
		if e != nil {
			return e
		}
		if r.PreviousVersion() != previousDevice.Ref.CredentialVersion || previousDevice.Status != identitymodel.CredentialRevoked || previousDevice.Version != r.PreviousRecordVersion()+1 || r.DeviceStatement.PreviousPublicKey != previousDevice.Key.PublicKey || r.PublicKey != next.Key.PublicKey || r.KeyID != next.Key.KeyID || r.SecretRef != next.SecretRef || r.SecretVersion != next.SecretVersion || !r.CreatedAt.Equal(next.CreatedAt) {
			return domaincore.ErrInvalidLease
		}
		previousDevice = next
	}
	if previousDevice.Ref != device.Ref || previousDevice.Key != device.Key {
		return domaincore.ErrInvalidLease
	}
	encrypted, version, e := tx.Secrets().Get(ctx, device.SecretRef)
	if e != nil {
		return e
	}
	if version != device.SecretVersion || encrypted.Validate() != nil || encrypted.DataKeyVersion != v.progress.envelope.DataKeyVersion || encrypted.Purpose != secretmodel.PurposeDeviceAudit {
		return domaincore.ErrInvalidLease
	}
	v.ownerCredential, v.deviceCredential = owner, device
	v.activeDeviceSecret, v.activeDeviceSecretVersion = encrypted.Clone(), version
	return nil
}
