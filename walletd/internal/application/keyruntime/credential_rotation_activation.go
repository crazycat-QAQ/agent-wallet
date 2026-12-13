package keyruntime

import (
	"context"
	"encoding/json"
	"errors"
	requestauth "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/auth"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

func (s *CredentialRotations) prepareDevice(ctx context.Context, src credentialRotationSource, password secretmodel.SecretBytes) (record identitymodel.CredentialRotationRecord, candidate secretmodel.EncryptedSecretEnvelope, err error) {
	r := src.record
	if password.Len() == 0 || password.Len() > secretmodel.MaxPasswordBytes {
		return r, candidate, domaincore.ErrInvalidArgument
	}
	progress := src.identity.progress
	protector, err := selectKeyProtector(s.r.instances.protectors, progress.envelope.WrappedIDK.ProtectorID, password)
	if err != nil {
		return r, candidate, err
	}
	key, err := protector.UnwrapKey(ctx, progress.envelope.WrappedIDK, secretmodel.UnwrapKeyRequest{Password: password, Context: wrapContext(progress.parent, progress.envelope.DataKeyVersion, progress.envelope.WrappedIDK.ProtectorID)})
	defer key.Destroy()
	if err != nil {
		return r, candidate, err
	}
	if key.Len() != secretmodel.DataKeyBytes {
		return r, candidate, domaincore.ErrSecretCipher
	}
	initializer := InstanceIdentityInitialization{deriver: s.r.instances.deriver}
	handle := initializer.initHandle(ctx, progress, key)
	defer handle.Destroy()
	oldSeed, err := s.r.identity.decryptSeed(ctx, src.identity.activeDeviceSecret, identityAAD(progress, src.device.SecretRef), handle, src.device.Key.PublicKey)
	defer oldSeed.Destroy()
	if err != nil {
		return r, candidate, err
	}
	// Verify the unchanged Audit seed as well before accepting this IDK.
	audit, err := s.r.identity.decryptSeed(ctx, src.identity.secrets[1], identityAAD(progress, src.identity.identity.AuditSecret()), handle, src.identity.identity.AuditPublicKey)
	audit.Destroy()
	if err != nil {
		return r, candidate, err
	}
	seed, err := generateDataKey(ctx, s.r.instances.entropy)
	defer seed.Destroy()
	if err != nil {
		return r, candidate, err
	}
	r.PublicKey, err = s.signatures.PublicKeyFromDeviceSeed(ctx, seed)
	if err != nil {
		return r, candidate, err
	}
	r.KeyID, err = s.signatures.KeyID(r.PublicKey)
	if err != nil {
		return r, candidate, err
	}
	if r.PublicKey == src.device.Key.PublicKey || r.PublicKey == src.identity.identity.AuditPublicKey {
		return r, candidate, domaincore.ErrIdentityKeyMismatch
	}
	r.SecretRef = identitymodel.DeviceRotationSecret(r.Subject.InstanceID, r.Subject.CredentialVersion)
	r.SecretVersion = 1
	aad := identityAAD(progress, r.SecretRef)
	candidate, err = s.r.identity.cipher.Encrypt(ctx, seed, aad, handle)
	if err != nil {
		return r, candidate, err
	}
	check, err := s.r.identity.decryptSeed(ctx, candidate, aad, handle, r.PublicKey)
	check.Destroy()
	if err != nil {
		return r, candidate, err
	}
	r.DeviceStatement = identitymodel.DeviceRotationStatement{Body: r.DeviceBody, PreviousPublicKey: src.device.Key.PublicKey, PublicKey: r.PublicKey, OwnerCommandHash: r.CommandHash}
	r.PreviousDeviceSignature, err = s.deviceSignatures.SignDeviceRotation(ctx, oldSeed, r.DeviceStatement)
	if err != nil {
		return r, candidate, err
	}
	r.DeviceSignature, err = s.deviceSignatures.SignDeviceRotation(ctx, seed, r.DeviceStatement)
	if err != nil {
		return r, candidate, err
	}
	return r, candidate, ctx.Err()
}

func (s *CredentialRotations) activate(ctx context.Context, tx storageports.TxPorts, src credentialRotationSource, r identitymodel.CredentialRotationRecord, candidate secretmodel.EncryptedSecretEnvelope) error {
	record := domaincore.RecordVersion{Version: 1, CreatedAt: r.CreatedAt, UpdatedAt: r.CreatedAt}
	key := identitymodel.CredentialKey{PublicKey: r.PublicKey, KeyID: r.KeyID}
	switch r.Subject.Kind {
	case identitymodel.PrincipalOwner:
		next := identitymodel.OwnerCredential{Ref: identitymodel.OwnerCredentialRef{InstanceID: r.Subject.InstanceID, CredentialVersion: r.Subject.CredentialVersion}, Key: key, Status: identitymodel.CredentialCandidate, RecordVersion: record}
		if e := tx.Identity().CreateOwner(ctx, next); e != nil {
			return e
		}
		old := src.owner
		old.Status = identitymodel.CredentialRevoked
		old.Version++
		old.UpdatedAt = r.CreatedAt
		if e := tx.Identity().CompareAndSetOwner(ctx, src.owner.Version, old); e != nil {
			return e
		}
		next.Status = identitymodel.CredentialActive
		next.Version++
		if e := tx.Identity().CompareAndSetOwner(ctx, 1, next); e != nil {
			return e
		}
		parent := src.parent
		parent.OwnerPublicKeyVersion = uint64(next.Ref.CredentialVersion)
		parent.Version++
		parent.UpdatedAt = r.CreatedAt
		if e := tx.Instances().CompareAndSet(ctx, src.parent.Version, parent); e != nil {
			return e
		}
	case identitymodel.PrincipalAgent:
		next := identitymodel.AgentCredential{Ref: identitymodel.AgentCredentialRef{Wallet: r.AgentBody.Wallet, AgentID: r.Subject.PrincipalID, CredentialVersion: r.Subject.CredentialVersion}, BindingVersion: r.BindingVersion(), Key: key, Scopes: r.AgentBody.Clone().Scopes, Status: identitymodel.CredentialCandidate, RecordVersion: record}
		if e := tx.Identity().CreateAgent(ctx, next); e != nil {
			return e
		}
		old := src.agent.Clone()
		old.Status = identitymodel.CredentialRevoked
		old.Version++
		old.UpdatedAt = r.CreatedAt
		if e := tx.Identity().CompareAndSetAgent(ctx, src.agent.Version, old); e != nil {
			return e
		}
		next.Status = identitymodel.CredentialActive
		next.Version++
		if e := tx.Identity().CompareAndSetAgent(ctx, 1, next); e != nil {
			return e
		}
	case identitymodel.PrincipalDevice:
		v, e := tx.Secrets().Put(ctx, r.SecretRef, nil, candidate)
		if e != nil {
			return e
		}
		if v != 1 {
			return domaincore.ErrStorageFailure
		}
		next := identitymodel.DeviceCredential{Ref: identitymodel.DeviceCredentialRef{DeviceSubjectRef: src.device.Ref.DeviceSubjectRef, CredentialVersion: r.Subject.CredentialVersion}, SubjectInstanceID: r.Subject.InstanceID, NodeRole: src.device.NodeRole, Key: key, Status: identitymodel.CredentialCandidate, SecretRef: r.SecretRef, SecretVersion: v, RecordVersion: record}
		if e = tx.Identity().CreateDevice(ctx, next); e != nil {
			return e
		}
		old := src.device
		old.Status = identitymodel.CredentialRevoked
		old.Version++
		old.UpdatedAt = r.CreatedAt
		if e = tx.Identity().CompareAndSetDevice(ctx, src.device.Version, old); e != nil {
			return e
		}
		next.Status = identitymodel.CredentialActive
		next.Version++
		if e = tx.Identity().CompareAndSetDevice(ctx, 1, next); e != nil {
			return e
		}
		parent := src.parent
		parent.Version++
		parent.UpdatedAt = r.CreatedAt
		if e = tx.Instances().CompareAndSet(ctx, src.parent.Version, parent); e != nil {
			return e
		}
	default:
		return domaincore.ErrInvalidArgument
	}
	return tx.Rotations().Create(ctx, r)
}

func rotationResolutionScope(ref identitymodel.CredentialRotationRef) secretmodel.SecretScope {
	scope := instanceScope(ref.Scope.InstanceID)
	if ref.Scope.WalletID != "" {
		scope = walletScope(domaincore.WalletRef{InstanceID: ref.Scope.InstanceID, WalletID: ref.Scope.WalletID})
	}
	return scope
}

func (s *CredentialRotations) rotationBarrier(ref identitymodel.CredentialRotationRef, hash identitymodel.MessageDigest) *passwordActivation {
	c := s.r.cache
	c.mu.Lock()
	defer c.mu.Unlock()
	a := c.changes[rotationResolutionScope(ref)]
	if a != nil && a.rotation != nil && a.id == ref.OperationID && a.oldHash == [32]byte(hash) {
		return a
	}
	return nil
}

// The operation/body can be retried with the same identifiers after a confirmed
// rollback. Only the exact barrier observed with the DB snapshot may be cleared;
// a concurrent resolver must never clear a replacement attempt's barrier.
func (s *CredentialRotations) releaseResolvedFreeze(ref identitymodel.CredentialRotationRef, hash identitymodel.MessageDigest, expected *passwordActivation) error {
	c := s.r.cache
	c.mu.Lock()
	defer c.mu.Unlock()
	scope := rotationResolutionScope(ref)
	a := c.changes[scope]
	if a == nil || a.rotation == nil || a.id != ref.OperationID || a.oldHash != [32]byte(hash) {
		return nil // Another resolver already finished, or this is unrelated work.
	}
	if a != expected {
		return domaincore.ErrVersionConflict
	}
	if !a.uncertain {
		return domaincore.ErrSecretInUse
	}
	delete(c.changes, scope)
	return nil
}

func (s *CredentialRotations) resolveTarget(ctx context.Context, tx storageports.TxPorts, b identitymodel.RotationResolutionBody) (identitymodel.CredentialRotationResult, *passwordActivation, error) {
	record, e := tx.Rotations().Get(ctx, b.Target)
	if e == nil {
		if record.Subject.Kind != b.Kind || record.Authorization.Message.Header.BodyHash != b.BodyHash {
			return identitymodel.CredentialRotationResult{}, nil, domaincore.ErrIdempotencyConflict
		}
		owner, e := tx.Identity().GetOwner(ctx, identitymodel.OwnerCredentialRef{InstanceID: b.InstanceID, CredentialVersion: identitymodel.CredentialVersion(record.Authorization.Message.Header.CredentialVersion)})
		if e != nil {
			return identitymodel.CredentialRotationResult{}, nil, e
		}
		if e = requestauth.VerifyCommittedRotation(ctx, tx, record, owner.Key.PublicKey, s.codec, s.bodies, s.signatures, s.deviceSignatures); e != nil {
			return identitymodel.CredentialRotationResult{}, nil, e
		}
		return record.Result(), s.rotationBarrier(b.Target, b.BodyHash), nil
	}
	if !errors.Is(e, domaincore.ErrNotFound) {
		return identitymodel.CredentialRotationResult{}, nil, e
	}
	scope := instanceScope(b.InstanceID)
	if b.Target.Scope.WalletID != "" {
		scope = walletScope(domaincore.WalletRef{InstanceID: b.InstanceID, WalletID: b.Target.Scope.WalletID})
	}
	s.r.cache.mu.Lock()
	pending := s.r.cache.changes[scope]
	var source *credentialRotationSource
	if pending != nil {
		if pending.rotation == nil || !pending.uncertain || pending.id != b.Target.OperationID || pending.oldHash != [32]byte(b.BodyHash) {
			s.r.cache.mu.Unlock()
			return identitymodel.CredentialRotationResult{}, nil, domaincore.ErrSecretInUse
		}
		source = pending.rotation
		if source.record.Subject.Kind != b.Kind {
			s.r.cache.mu.Unlock()
			return identitymodel.CredentialRotationResult{}, nil, domaincore.ErrIdempotencyConflict
		}
	}
	s.r.cache.mu.Unlock()
	if source != nil {
		if e = s.validateSource(ctx, tx, *source); e != nil {
			return identitymodel.CredentialRotationResult{}, nil, e
		}
	}
	return identitymodel.CredentialRotationResult{Ref: b.Target, Kind: b.Kind, Applied: false}, pending, nil
}

func (s *CredentialRotations) Resolve(ctx context.Context, q identitymodel.RotationResolutionRequest) (result identitymodel.CredentialRotationResult, err error) {
	defer func() {
		err = keyServiceError(err)
		if err != nil {
			result = identitymodel.CredentialRotationResult{}
		}
	}()
	if err = s.ready(ctx); err != nil {
		return result, err
	}
	if err = q.Body.Validate(); err != nil {
		return result, err
	}
	ctx, cancel := context.WithTimeout(ctx, instanceKeyTimeout)
	defer cancel()
	work, e := s.r.cache.startWork(ctx)
	if e != nil {
		return result, e
	}
	defer s.r.cache.finishWork(work)
	ctx = work.ctx
	hash, err := s.bodies.HashRotationResolutionBody(q.Body)
	if err != nil {
		return result, err
	}
	p, err := s.authorize(ctx, q.Authorization, hash, q.Body.OperationID, identitymodel.ActionCredentialRotationResolve, identitymodel.MessageResource{Kind: identitymodel.ResourceInstance, InstanceID: q.Body.InstanceID})
	if err != nil {
		return result, err
	}
	out, err := s.replay.Execute(ctx, p, identitymodel.ReplayExecution{OperationID: q.Body.OperationID, BodyType: q.Authorization.Message.Header.BodyType, BodyHash: hash}, func(c context.Context, tx storageports.TxPorts, _ domaincore.OperationRef) ([]byte, error) {
		resolved, _, e := s.resolveTarget(c, tx, q.Body)
		if e != nil {
			return nil, e
		}
		return json.Marshal(resolved)
	})
	if err != nil {
		return result, err
	}
	if err = json.Unmarshal(out.Operation.Result, &result); err != nil || result.Ref != q.Body.Target || result.Kind != q.Body.Kind {
		return identitymodel.CredentialRotationResult{}, domaincore.ErrStorageFailure
	}
	// A cached earlier "not applied" answer must not clear a later uncertain
	// retry of the same operation. Reconcile AGAIN before releasing a barrier.
	var observed identitymodel.CredentialRotationResult
	var pending *passwordActivation
	err = s.store.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
		if _, e := s.auth.CurrentOwner(tx.Context(), tx, p); e != nil {
			return e
		}
		var e error
		observed, pending, e = s.resolveTarget(tx.Context(), tx, q.Body)
		return e
	})
	if err != nil {
		return identitymodel.CredentialRotationResult{}, err
	}
	if observed != result {
		return identitymodel.CredentialRotationResult{}, domaincore.ErrVersionConflict
	}
	if err = s.releaseResolvedFreeze(q.Body.Target, q.Body.BodyHash, pending); err != nil {
		return identitymodel.CredentialRotationResult{}, err
	}
	return result, nil
}
