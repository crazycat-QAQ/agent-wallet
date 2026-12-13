package keyruntime

import (
	"bytes"
	"context"
	"errors"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	cryptoports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/crypto"
	protocolports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"time"
)

// NewIdentityKeyRuntime is the production composition for an initialized node.
// It uses the SAME IDK/WDK cache and revocation machinery as KeyRuntime. The
// expected role is trusted startup configuration; environment comes from the
// persisted, signed init intent. No runtime identity-validation bypass exists.
func NewIdentityKeyRuntime(store storageports.UnitOfWork, entropy cryptoports.EntropySource, deriver cryptoports.PurposeKeyDeriver, protectors cryptoports.KeyProtectorRegistry, cipher cryptoports.EnvelopeCipher, codec protocolports.InstanceInitIntentCodec, signatures protocolports.IdentitySignatures, opts KeyRuntimeOptions, role domaincore.NodeRole) (*KeyRuntime, error) {
	if cipher == nil || codec == nil || signatures == nil || !role.IsInstanceRole() {
		return nil, domaincore.ErrInvalidArgument
	}
	r, err := NewKeyRuntime(store, entropy, deriver, protectors, opts)
	if err != nil {
		return nil, err
	}
	r.identity = &instanceIdentityGuard{store: store, cipher: cipher, codec: codec, signatures: signatures, role: role}
	return r, nil
}

type instanceIdentityGuard struct {
	store      storageports.UnitOfWork
	cipher     cryptoports.EnvelopeCipher
	codec      protocolports.InstanceInitIntentCodec
	signatures protocolports.IdentitySignatures
	role       domaincore.NodeRole
}

func (g *instanceIdentityGuard) readCheckpoint(ctx context.Context, tx storageports.TxPorts, id domaincore.InstanceID) (identityCheckpoint, error) {
	v, err := readIdentityCheckpoint(ctx, tx, id, g.codec, g.signatures)
	if err != nil {
		return identityCheckpoint{}, err
	}
	if v.progress.parent.State != domaincore.InstanceInitialized || v.progress.operation.State != domaincore.OperationSucceeded {
		return identityCheckpoint{}, domaincore.ErrInvalidTransition
	}
	if v.progress.parent.NodeRole != g.role {
		return identityCheckpoint{}, domaincore.ErrScopeMismatch
	}
	if err = g.attach(ctx, tx, &v, false); err != nil {
		return identityCheckpoint{}, err
	}
	return v, nil
}

func (g *instanceIdentityGuard) read(ctx context.Context, id domaincore.InstanceID) (result identityCheckpoint, err error) {
	err = g.store.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
		var e error
		result, e = g.readCheckpoint(tx.Context(), tx, id)
		return e
	})
	if err != nil {
		return identityCheckpoint{}, err
	}
	return result, nil
}

func (g *instanceIdentityGuard) verifyUnlock(ctx context.Context, r *KeyRuntime, before instanceKeySnapshot, key secretmodel.SecretBytes) (identityCheckpoint, error) {
	var v identityCheckpoint
	err := g.store.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
		var e error
		v, e = readIdentityCheckpoint(tx.Context(), tx, before.parent.ID, g.codec, g.signatures)
		if e != nil {
			return e
		}
		if v.progress.parent.State != domaincore.InstanceInitialized || v.progress.parent.NodeRole != g.role {
			return domaincore.ErrScopeMismatch
		}
		return g.attach(tx.Context(), tx, &v, true)
	})
	if err != nil {
		return identityCheckpoint{}, err
	}
	if v.progress.parent != before.parent || v.progress.keyVersion != before.version || wrapperFingerprint(v.progress.envelope.WrappedIDK, v.progress.envelope.DataKeyVersion) != wrapperFingerprint(before.envelope.WrappedIDK, before.envelope.DataKeyVersion) {
		return identityCheckpoint{}, domaincore.ErrInvalidLease
	}
	// The candidate IDK remains owned by Unseal until successful publication.
	h := newPurposeHandle(ctx, ctx, time.Now().Add(instanceKeyTimeout), before.binding(), []secretmodel.SecretPurpose{secretmodel.PurposeDeviceAudit}, func(p secretmodel.SecretPurpose, out *secretmodel.SecretBytes) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		var e error
		*out, e = r.instances.deriver.Derive(key, before.binding(), p)
		if e == nil && out.Len() != secretmodel.DataKeyBytes {
			return domaincore.ErrKeyDerivation
		}
		return e
	}, func() {})
	defer h.Destroy()
	deviceRef, devicePublic, deviceEncrypted := v.identity.DeviceSecret(), v.identity.DevicePublicKey, v.secrets[0]
	if v.deviceCredential.Ref.InstanceID != "" {
		deviceRef, devicePublic, deviceEncrypted = v.deviceCredential.SecretRef, v.deviceCredential.Key.PublicKey, v.activeDeviceSecret
	}
	for i, ref := range []secretmodel.SecretKey{deviceRef, v.identity.AuditSecret()} {
		public := devicePublic
		encrypted := deviceEncrypted
		if i == 1 {
			public = v.identity.AuditPublicKey
			encrypted = v.secrets[1]
		}
		seed, e := g.decryptSeed(ctx, encrypted, identityAAD(v.progress, ref), h, public)
		seed.Destroy()
		if e != nil {
			return identityCheckpoint{}, e
		}
	}
	if err = ctx.Err(); err != nil {
		return identityCheckpoint{}, err
	}
	return v, nil
}

func (g *instanceIdentityGuard) decryptSeed(ctx context.Context, e secretmodel.EncryptedSecretEnvelope, aad secretmodel.SecretAAD, h secretmodel.DataKeyHandle, expected identitymodel.IdentityPublicKey) (seed secretmodel.SecretBytes, err error) {
	completed := false
	defer func() {
		if !completed || err != nil {
			seed.Destroy()
			seed = secretmodel.SecretBytes{}
		}
	}()
	seed, err = g.cipher.Decrypt(ctx, e, aad, h)
	if err != nil {
		return seed, err
	}
	public, err := g.signatures.PublicKeyFromDeviceSeed(ctx, seed)
	if err != nil {
		return seed, err
	}
	if public != expected {
		return seed, domaincore.ErrIdentityKeyMismatch
	}
	if err = ctx.Err(); err != nil {
		return seed, err
	}
	completed = true
	return seed, nil
}

// Every IDK/WDK borrow in an identity runtime also checks the initial identity
// checkpoint pinned at unlock. Changed/missing identity invalidates the whole
// instance grant. Transient storage/cancellation failures deny this operation
// without revoking an unrelated replacement grant.
func (g *instanceIdentityGuard) checkEntry(ctx context.Context, r *KeyRuntime, e *cachedKey) error {
	if e.identity == nil {
		r.cache.invalidate(e)
		return domaincore.ErrIdentityUnavailable
	}
	latest, err := g.read(ctx, r.opts.InstanceID)
	if err != nil {
		if staleStorage(err) || errors.Is(err, domaincore.ErrInvalidTransition) || errors.Is(err, domaincore.ErrInvalidLease) || errors.Is(err, domaincore.ErrIdentityUnavailable) {
			r.cache.invalidate(e)
		}
		return err
	}
	if sameIdentityCheckpoint(*e.identity, latest) != nil {
		r.cache.invalidate(e)
		return domaincore.ErrInvalidLease
	}
	if err = e.ctx.Err(); err != nil {
		return domaincore.ErrInstanceSealed
	}
	return ctx.Err()
}

func deviceIdentity(v identityCheckpoint) identitymodel.DeviceIdentity {
	if v.deviceCredential.Ref.InstanceID == "" {
		// Bootstrap inspection (including the one-time v5 bridge) is not an
		// unlocked runtime capability. Its public initial identity stays usable.
		return identitymodel.DeviceIdentity{InstanceID: v.progress.parent.ID, NodeRole: v.progress.parent.NodeRole, Environment: v.progress.parent.Environment, PublicKey: v.identity.DevicePublicKey, KeyID: v.identity.DeviceKeyID, CredentialVersion: 1}
	}
	return identitymodel.DeviceIdentity{ID: v.deviceCredential.Ref.DeviceID, InstanceID: v.progress.parent.ID, NodeRole: v.progress.parent.NodeRole, Environment: v.progress.parent.Environment, PublicKey: v.deviceCredential.Key.PublicKey, KeyID: v.deviceCredential.Key.KeyID, CredentialVersion: domaincore.StateVersion(v.deviceCredential.Ref.CredentialVersion)}
}

func (g *instanceIdentityGuard) attach(ctx context.Context, tx storageports.TxPorts, v *identityCheckpoint, legacy bool) error {
	codec, _ := g.codec.(protocolports.CanonicalCodec)
	bodies, _ := g.codec.(protocolports.CredentialRotationCodec)
	deviceSignatures, _ := g.signatures.(protocolports.DeviceRotationSignatures)
	return attachActiveCredentials(ctx, tx, v, legacy, codec, bodies, g.signatures, deviceSignatures)
}

func sameEncryptedSecret(a, b secretmodel.EncryptedSecretEnvelope) bool {
	return a.EnvelopeVersion == b.EnvelopeVersion && a.CipherAlgorithm == b.CipherAlgorithm && a.DataKeyVersion == b.DataKeyVersion && a.Purpose == b.Purpose && a.AADHash == b.AADHash && bytes.Equal(a.Nonce, b.Nonce) && bytes.Equal(a.Ciphertext, b.Ciphertext)
}
