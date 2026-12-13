package keyruntime

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	cryptoports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/crypto"
	keyports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/keys"
	protocolports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"sync"
	"time"
)

const initProofLifetime = 15 * time.Minute

const initProofClockSkew = 30 * time.Second

// InstanceIdentityInitialization owns bootstrap only. Public-key selection must
// come from the protected installer; possession of any key is not registration
// authority. Dependencies are fixed in bootstrap, never supplied by requests.
type InstanceIdentityInitialization struct {
	store       storageports.UnitOfWork
	prepare     *InstanceInitialization
	entropy     cryptoports.EntropySource
	deriver     cryptoports.PurposeKeyDeriver
	protectors  cryptoports.KeyProtectorRegistry
	cipher      cryptoports.EnvelopeCipher
	codec       protocolports.CanonicalCodec
	intentCodec protocolports.InstanceInitIntentCodec
	signatures  protocolports.IdentitySignatures
	gate        sync.Mutex
	now         func() time.Time
}

var _ keyports.InstanceIdentityInitializer = (*InstanceIdentityInitialization)(nil)

func NewInstanceIdentityInitializer(store storageports.UnitOfWork, entropy cryptoports.EntropySource, deriver cryptoports.PurposeKeyDeriver, protectors cryptoports.KeyProtectorRegistry, cipher cryptoports.EnvelopeCipher, codec protocolports.CanonicalCodec, intentCodec protocolports.InstanceInitIntentCodec, signatures protocolports.IdentitySignatures) (*InstanceIdentityInitialization, error) {
	if deriver == nil || cipher == nil || codec == nil || intentCodec == nil || signatures == nil {
		return nil, domaincore.ErrInvalidArgument
	}
	p, err := NewInstanceInitializer(store, entropy, protectors)
	if err != nil {
		return nil, err
	}
	return &InstanceIdentityInitialization{store: store, prepare: p, entropy: entropy, deriver: deriver, protectors: protectors, cipher: cipher, codec: codec, intentCodec: intentCodec, signatures: signatures, now: time.Now}, nil
}

func (s *InstanceIdentityInitialization) ready(ctx context.Context) error {
	if ctx == nil || s == nil || s.store == nil || s.prepare == nil || s.entropy == nil || s.deriver == nil || s.protectors == nil || s.cipher == nil || s.codec == nil || s.intentCodec == nil || s.signatures == nil || s.now == nil {
		return domaincore.ErrInvalidArgument
	}
	return ctx.Err()
}

func (s *InstanceIdentityInitialization) checkWindow(m identitymodel.OwnerCommand) error {
	now := s.now().UnixMilli()
	if now < 0 || int64(m.Expiry) <= now || int64(m.IssuedAt) > now+initProofClockSkew.Milliseconds() || m.Expiry-m.IssuedAt > identitymodel.MessageTime(initProofLifetime.Milliseconds()) {
		return domaincore.ErrInvalidArgument
	}
	return nil
}

func (s *InstanceIdentityInitialization) authorize(ctx context.Context, req identitymodel.InstanceIdentityInitRequest) (body, command identitymodel.MessageDigest, err error) {
	if err = req.Validate(); err != nil {
		return body, command, err
	}
	body, err = s.intentCodec.HashInstanceInitIntent(req.Intent)
	if err != nil || body == (identitymodel.MessageDigest{}) {
		return identitymodel.MessageDigest{}, command, domaincore.ErrIdentityOperationFailed
	}
	m := req.Authorization.Message
	if m.Header.BodyType != identitymodel.BodyInstanceInit || m.Header.BodyHash != body || m.Header.Environment != req.Intent.Environment ||
		m.Header.Resource != (identitymodel.MessageResource{Kind: identitymodel.ResourceInstance, InstanceID: req.Intent.InstanceID}) ||
		m.Header.CredentialVersion != 1 || m.CommandSequence != 1 || m.PreviousCommandHash != (identitymodel.MessageDigest{}) ||
		m.Request.RequestID != string(req.Intent.OperationID) || m.Request.IdempotencyKey != identitymodel.InstanceInitIdentityKey {
		return body, command, domaincore.ErrInvalidArgument
	}
	if err = s.checkWindow(m); err != nil {
		return body, command, err
	}
	if err = s.signatures.VerifyOwnerCommand(ctx, req.Intent.OwnerPublicKey, req.Authorization); err != nil {
		return body, command, err
	}
	command, err = s.codec.HashOwnerCommand(m)
	if err != nil || command == (identitymodel.MessageDigest{}) {
		return body, identitymodel.MessageDigest{}, domaincore.ErrIdentityOperationFailed
	}
	return body, command, nil
}

type identityCheckpoint struct {
	progress                  initProgress
	binding                   identitymodel.InstanceInitBinding
	identity                  identitymodel.InstanceIdentityRecord
	secrets                   [2]secretmodel.EncryptedSecretEnvelope
	versions                  [2]domaincore.StateVersion
	ownerCredential           identitymodel.OwnerCredential
	deviceCredential          identitymodel.DeviceCredential
	activeDeviceSecret        secretmodel.EncryptedSecretEnvelope
	activeDeviceSecretVersion domaincore.StateVersion
}

func (s *InstanceIdentityInitialization) readCheckpoint(ctx context.Context, tx storageports.TxPorts, id domaincore.InstanceID) (identityCheckpoint, error) {
	return readIdentityCheckpoint(ctx, tx, id, s.intentCodec, s.signatures)
}

func readIdentityCheckpoint(ctx context.Context, tx storageports.TxPorts, id domaincore.InstanceID, codec protocolports.InstanceInitIntentCodec, signatures protocolports.IdentitySignatures) (identityCheckpoint, error) {
	var v identityCheckpoint
	p, err := readInitProgress(ctx, tx, id)
	if err != nil {
		return v, err
	}
	v.progress = p
	b, err := tx.InstanceIdentity().GetBinding(ctx, id)
	if err != nil && !errors.Is(err, domaincore.ErrNotFound) {
		return identityCheckpoint{}, err
	}
	if err == nil {
		hash, e := codec.HashInstanceInitIntent(b.Intent)
		if e != nil || hash != b.BodyHash || b.Validate() != nil || b.Intent.InstanceInitParameters != (identitymodel.InstanceInitParameters{InstanceID: id, NodeRole: p.parent.NodeRole, Environment: p.parent.Environment}) || b.Intent.OperationID != p.operation.Ref.OperationID {
			return identityCheckpoint{}, domaincore.ErrStorageFailure
		}
		if _, e = signatures.KeyID(b.Intent.OwnerPublicKey); e != nil {
			return identityCheckpoint{}, domaincore.ErrStorageFailure
		}
		v.binding = b
	}
	r, err := tx.InstanceIdentity().GetIdentity(ctx, id)
	if err != nil && !errors.Is(err, domaincore.ErrNotFound) {
		return identityCheckpoint{}, err
	}
	if err == nil {
		v.identity = r
	} else {
		r = identitymodel.InstanceIdentityRecord{}
	}
	refs := identitymodel.InstanceIdentityRecord{InstanceID: id}
	for i, key := range []secretmodel.SecretKey{refs.DeviceSecret(), refs.AuditSecret()} {
		e, version, eerr := tx.Secrets().Get(ctx, key)
		if eerr != nil && !errors.Is(eerr, domaincore.ErrNotFound) {
			return identityCheckpoint{}, eerr
		}
		if eerr == nil {
			if version != 1 || e.Validate() != nil || e.DataKeyVersion != p.envelope.DataKeyVersion || e.Purpose != secretmodel.PurposeDeviceAudit {
				return identityCheckpoint{}, domaincore.ErrStorageFailure
			}
			v.secrets[i], v.versions[i] = e.Clone(), version
		}
	}
	if p.parent.State == domaincore.InstanceUninitialized {
		if p.parent.OwnerPublicKeyVersion != 0 || v.identity.InstanceID != "" || v.versions != [2]domaincore.StateVersion{} {
			return identityCheckpoint{}, domaincore.ErrStorageFailure
		}
		if v.binding.Intent.InstanceID != "" && (p.operation.State != domaincore.OperationRunning || p.keyVersion == 0) {
			return identityCheckpoint{}, domaincore.ErrStorageFailure
		}
		return v, nil
	}
	if v.binding.Intent.InstanceID == "" || r.Validate() != nil || r.InstanceID != id || r.OperationID != p.operation.Ref.OperationID || v.versions != [2]domaincore.StateVersion{1, 1} || r.CreatedAt.Before(b.CreatedAt) || r.DevicePublicKey == b.Intent.OwnerPublicKey || r.AuditPublicKey == b.Intent.OwnerPublicKey {
		return identityCheckpoint{}, domaincore.ErrStorageFailure
	}
	for _, key := range []struct {
		public identitymodel.IdentityPublicKey
		id     identitymodel.SigningKeyID
	}{{r.DevicePublicKey, r.DeviceKeyID}, {r.AuditPublicKey, r.AuditKeyID}} {
		kid, e := signatures.KeyID(key.public)
		if e != nil || kid != key.id {
			return identityCheckpoint{}, domaincore.ErrStorageFailure
		}
	}
	receipt, err := json.Marshal(r)
	if err != nil || !bytes.Equal(receipt, p.operation.Result) {
		return identityCheckpoint{}, domaincore.ErrStorageFailure
	}
	return v, nil
}

func sameIdentityCheckpoint(a, b identityCheckpoint) error {
	if err := sameInitCheckpoint(a.progress, b.progress); err != nil {
		return err
	}
	if a.binding != b.binding || a.identity != b.identity || a.versions != b.versions || a.ownerCredential != b.ownerCredential || a.deviceCredential != b.deviceCredential || a.activeDeviceSecretVersion != b.activeDeviceSecretVersion {
		return domaincore.ErrVersionConflict
	}
	if !sameEncryptedSecret(a.activeDeviceSecret, b.activeDeviceSecret) {
		return domaincore.ErrVersionConflict
	}
	for i, x := range a.secrets {
		y := b.secrets[i]
		if x.EnvelopeVersion != y.EnvelopeVersion || x.CipherAlgorithm != y.CipherAlgorithm || x.DataKeyVersion != y.DataKeyVersion || x.Purpose != y.Purpose || x.AADHash != y.AADHash || !bytes.Equal(x.Nonce, y.Nonce) || !bytes.Equal(x.Ciphertext, y.Ciphertext) {
			return domaincore.ErrVersionConflict
		}
	}
	return nil
}

func (s *InstanceIdentityInitialization) read(ctx context.Context, id domaincore.InstanceID) (result identityCheckpoint, err error) {
	err = s.store.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
		var e error
		result, e = s.readCheckpoint(tx.Context(), tx, id)
		return e
	})
	if err != nil {
		return identityCheckpoint{}, err
	}
	return result, nil
}

// Owns an independently unwrapped IDK for one initialization call. It never
// touches the normal access/cache/lease machinery, even for an UNINITIALIZED
// parent. Context/deadline/Destroy revoke all derived keys through purposeHandle.
func (s *InstanceIdentityInitialization) initHandle(ctx context.Context, p initProgress, key secretmodel.SecretBytes) *purposeHandle {
	data := secretmodel.DataKeyContext{Scope: secretmodel.SecretScope{Kind: secretmodel.ScopeInstance, InstanceID: p.parent.ID}, Environment: p.parent.Environment, NodeRole: p.parent.NodeRole, DataKeyVersion: p.envelope.DataKeyVersion}
	return newPurposeHandle(ctx, ctx, time.Now().Add(instanceKeyTimeout), data, []secretmodel.SecretPurpose{secretmodel.PurposeDeviceAudit}, func(purpose secretmodel.SecretPurpose, result *secretmodel.SecretBytes) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		var err error
		*result, err = s.deriver.Derive(key, data, purpose)
		if err != nil {
			return err
		}
		if result.Len() != secretmodel.DataKeyBytes {
			return domaincore.ErrKeyDerivation
		}
		return ctx.Err()
	}, key.Destroy)
}

func identityAAD(p initProgress, key secretmodel.SecretKey) secretmodel.SecretAAD {
	return secretmodel.SecretAAD{Secret: key, Environment: p.parent.Environment, NodeRole: p.parent.NodeRole, DataKeyVersion: p.envelope.DataKeyVersion, EnvelopeVersion: secretmodel.EnvelopeV1}
}

func (s *InstanceIdentityInitialization) checkSeed(ctx context.Context, e secretmodel.EncryptedSecretEnvelope, aad secretmodel.SecretAAD, h secretmodel.DataKeyHandle, expected identitymodel.IdentityPublicKey) error {
	seed, err := s.cipher.Decrypt(ctx, e, aad, h)
	defer seed.Destroy()
	if err != nil {
		return err
	}
	public, err := s.signatures.PublicKeyFromDeviceSeed(ctx, seed)
	if err != nil {
		return err
	}
	if public != expected {
		return domaincore.ErrSecretAuthentication
	}
	return nil
}

func (s *InstanceIdentityInitialization) createSeed(ctx context.Context, p initProgress, ref secretmodel.SecretKey, h secretmodel.DataKeyHandle) (public identitymodel.IdentityPublicKey, id identitymodel.SigningKeyID, encrypted secretmodel.EncryptedSecretEnvelope, err error) {
	seed, err := generateDataKey(ctx, s.entropy) // same 32-byte CSPRNG primitive, independent draw
	defer seed.Destroy()
	if err != nil {
		return public, id, encrypted, err
	}
	public, err = s.signatures.PublicKeyFromDeviceSeed(ctx, seed)
	if err != nil {
		return public, id, encrypted, err
	}
	id, err = s.signatures.KeyID(public)
	if err != nil {
		return public, id, encrypted, err
	}
	if err = ctx.Err(); err != nil {
		return public, id, encrypted, err
	}
	aad := identityAAD(p, ref)
	encrypted, err = s.cipher.Encrypt(ctx, seed, aad, h)
	if err != nil {
		return public, id, encrypted, err
	}
	err = s.checkSeed(ctx, encrypted, aad, h, public)
	return public, id, encrypted, err
}

func (s *InstanceIdentityInitialization) result(v identityCheckpoint) (identitymodel.InstanceIdentityInitResult, error) {
	id, err := s.signatures.KeyID(v.binding.Intent.OwnerPublicKey)
	if err != nil {
		return identitymodel.InstanceIdentityInitResult{}, err
	}
	return identitymodel.InstanceIdentityInitResult{Progress: v.progress.result(), OwnerPublicKey: v.binding.Intent.OwnerPublicKey, OwnerKeyID: id, Identity: v.identity}, nil
}

func (s *InstanceIdentityInitialization) Initialize(ctx context.Context, req identitymodel.InstanceIdentityInitRequest) (result identitymodel.InstanceIdentityInitResult, err error) {
	defer func() {
		err = keyServiceError(err)
		if err != nil {
			result = identitymodel.InstanceIdentityInitResult{}
		}
	}()
	if err = s.ready(ctx); err != nil {
		return result, err
	}
	if !s.gate.TryLock() {
		return result, domaincore.ErrTransactionInUse
	}
	defer s.gate.Unlock()
	ctx, cancel := context.WithTimeout(ctx, instanceKeyTimeout)
	defer cancel()
	body, command, err := s.authorize(ctx, req)
	if err != nil {
		return result, err
	}
	progress, err := s.prepare.Inspect(ctx, req.Intent.InstanceID)
	if err != nil && !errors.Is(err, domaincore.ErrNotFound) {
		return result, err
	}
	if err == nil && progress.OperationID != req.Intent.OperationID {
		return result, domaincore.ErrIdempotencyConflict
	}
	if err != nil || progress.InstanceState != domaincore.InstanceInitialized {
		_, err = s.prepare.Prepare(ctx, identitymodel.InstanceInitRequest{InstanceInitParameters: req.Intent.InstanceInitParameters, OperationID: req.Intent.OperationID, Password: req.Password})
		if err != nil {
			return result, err
		}
	}
	before, err := s.read(ctx, req.Intent.InstanceID)
	if err != nil {
		return result, err
	}
	if before.progress.operation.Ref.OperationID != req.Intent.OperationID || before.progress.parent.NodeRole != req.Intent.NodeRole || before.progress.parent.Environment != req.Intent.Environment {
		return result, domaincore.ErrIdempotencyConflict
	}
	if before.binding.Intent.InstanceID != "" && (before.binding.Intent != req.Intent || before.binding.BodyHash != body) {
		return result, domaincore.ErrIdempotencyConflict
	}
	protector, err := selectKeyProtector(s.protectors, secretmodel.ProtectorPassword, req.Password)
	if err != nil {
		return result, err
	}
	key, err := protector.UnwrapKey(ctx, before.progress.envelope.WrappedIDK, secretmodel.UnwrapKeyRequest{Password: req.Password, Context: wrapContext(before.progress.parent, before.progress.envelope.DataKeyVersion, secretmodel.ProtectorPassword)})
	defer key.Destroy()
	if err != nil {
		return result, err
	}
	if key.Len() != secretmodel.DataKeyBytes {
		return result, domaincore.ErrSecretCipher
	}
	handle := s.initHandle(ctx, before.progress, key)
	defer handle.Destroy()
	if before.progress.parent.State == domaincore.InstanceInitialized {
		if before.progress.parent.OwnerPublicKeyVersion != 1 {
			return result, domaincore.ErrInvalidTransition
		}
		for i, ref := range []secretmodel.SecretKey{before.identity.DeviceSecret(), before.identity.AuditSecret()} {
			public := before.identity.DevicePublicKey
			if i == 1 {
				public = before.identity.AuditPublicKey
			}
			if err = s.checkSeed(ctx, before.secrets[i], identityAAD(before.progress, ref), handle, public); err != nil {
				return result, err
			}
		}
		handle.Destroy()
		key.Destroy()
		err = s.store.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
			latest, e := s.readCheckpoint(tx.Context(), tx, req.Intent.InstanceID)
			if e != nil {
				return e
			}
			if e = sameIdentityCheckpoint(before, latest); e != nil {
				return e
			}
			if e = ensureInitialCredentials(tx.Context(), tx, latest); e != nil {
				return e
			}
			return s.checkWindow(req.Authorization.Message)
		})
		if err != nil {
			return result, err
		}
		return s.result(before)
	}
	if before.progress.operation.State != domaincore.OperationRunning {
		return result, domaincore.ErrInvalidTransition
	}
	// Reserve Owner only after password authentication; no seeds exist yet.
	if before.binding.Intent.InstanceID == "" {
		var bound identityCheckpoint
		err = s.store.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
			current, e := s.readCheckpoint(tx.Context(), tx, req.Intent.InstanceID)
			if e != nil {
				return e
			}
			if e = sameIdentityCheckpoint(before, current); e != nil {
				return e
			}
			if e = s.checkWindow(req.Authorization.Message); e != nil {
				return e
			}
			at := s.now().UTC()
			if at.Before(current.progress.operation.UpdatedAt) {
				at = current.progress.operation.UpdatedAt
			}
			if e = tx.InstanceIdentity().CreateBinding(tx.Context(), identitymodel.InstanceInitBinding{Intent: req.Intent, BodyHash: body, CreatedAt: at}); e != nil {
				return e
			}
			bound, e = s.readCheckpoint(tx.Context(), tx, req.Intent.InstanceID)
			return e
		})
		if err != nil {
			return result, err
		}
		before = bound
	}
	r := identitymodel.InstanceIdentityRecord{InstanceID: req.Intent.InstanceID, OperationID: req.Intent.OperationID, OwnerCommandHash: command}
	var encrypted [2]secretmodel.EncryptedSecretEnvelope
	r.DevicePublicKey, r.DeviceKeyID, encrypted[0], err = s.createSeed(ctx, before.progress, r.DeviceSecret(), handle)
	if err != nil {
		return result, err
	}
	r.AuditPublicKey, r.AuditKeyID, encrypted[1], err = s.createSeed(ctx, before.progress, r.AuditSecret(), handle)
	if err != nil {
		return result, err
	}
	handle.Destroy()
	key.Destroy()
	r.CreatedAt = s.now().UTC()
	if r.CreatedAt.Before(before.binding.CreatedAt) {
		r.CreatedAt = before.binding.CreatedAt
	}
	if r.Validate() != nil || r.DevicePublicKey == req.Intent.OwnerPublicKey || r.AuditPublicKey == req.Intent.OwnerPublicKey {
		return result, domaincore.ErrIdentityOperationFailed
	}
	var after identityCheckpoint
	err = s.store.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
		current, e := s.readCheckpoint(tx.Context(), tx, req.Intent.InstanceID)
		if e != nil {
			return e
		}
		if e = sameIdentityCheckpoint(before, current); e != nil {
			return e
		}
		if e = s.checkWindow(req.Authorization.Message); e != nil {
			return e
		}
		for i, ref := range []secretmodel.SecretKey{r.DeviceSecret(), r.AuditSecret()} {
			version, e := tx.Secrets().Put(tx.Context(), ref, nil, encrypted[i])
			if e != nil {
				return e
			}
			if version != 1 {
				return domaincore.ErrStorageFailure
			}
		}
		if e = tx.InstanceIdentity().CreateIdentity(tx.Context(), r); e != nil {
			return e
		}
		if e = tx.Replay().InitializeOwnerChain(tx.Context(), r.InstanceID); e != nil {
			return e
		}
		parent := current.progress.parent
		expected := parent.Version
		parent.Version++
		parent.State = domaincore.InstanceInitialized
		parent.OwnerPublicKeyVersion = 1
		parent.UpdatedAt = r.CreatedAt
		if parent.UpdatedAt.Before(current.progress.parent.UpdatedAt) {
			parent.UpdatedAt = current.progress.parent.UpdatedAt
		}
		if e = tx.Instances().CompareAndSet(tx.Context(), expected, parent); e != nil {
			return e
		}
		op := current.progress.operation
		expected = op.Version
		op.Version++
		op.State = domaincore.OperationSucceeded
		op.UpdatedAt = r.CreatedAt
		if op.UpdatedAt.Before(current.progress.operation.UpdatedAt) {
			op.UpdatedAt = current.progress.operation.UpdatedAt
		}
		op.Result, e = json.Marshal(r)
		if e != nil {
			return domaincore.ErrStorageFailure
		}
		if e = tx.Operations().CompareAndSet(tx.Context(), expected, op); e != nil {
			return e
		}
		after, e = s.readCheckpoint(tx.Context(), tx, req.Intent.InstanceID)
		if e != nil {
			return e
		}
		return ensureInitialCredentials(tx.Context(), tx, after)
	})
	if err != nil {
		return result, err
	}
	return s.result(after)
}
