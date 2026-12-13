package keyruntime

import (
	"context"
	"fmt"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/recovery"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	keyports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/keys"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"log/slog"
	"slices"
	"sync"
	"time"
)

type deviceKeyService struct{ r *KeyRuntime }

var _ keyports.DeviceKeyService = deviceKeyService{}

type deviceKeyHandle struct {
	r        *KeyRuntime
	borrow   *cacheBorrow
	life     *purposeHandle
	identity identitymodel.DeviceIdentity
	gate     sync.Mutex
}

var _ identitymodel.DeviceKeyHandle = (*deviceKeyHandle)(nil)

// LiveDeviceIdentity verifies the runtime lease and the exact persisted
// identity checkpoint whose device seed was decrypted at unseal. It returns
// public fields only. Outgoing signatures still open the signing capability.
func (r *KeyRuntime) LiveDeviceIdentity(ctx context.Context, lease secretmodel.InstanceUnlockLease) (identitymodel.DeviceIdentity, error) {
	var zero identitymodel.DeviceIdentity
	if ctx == nil {
		return zero, domaincore.ErrInvalidArgument
	}
	call, cancel := context.WithTimeout(ctx, keyHandleTimeout)
	defer cancel()
	b, err := (deviceKeyService{r}).borrowDevice(call, lease)
	if err != nil {
		return zero, err
	}
	defer b.release()
	if err = r.identity.checkEntry(call, r, b.entry); err != nil {
		return zero, keyServiceError(err)
	}
	if b.Context().Err() != nil || (!b.entry.expires.IsZero() && !time.Now().Before(b.entry.expires)) {
		return zero, domaincore.ErrInvalidLease
	}
	return deviceIdentity(*b.entry.identity), nil
}

func (s deviceKeyService) Open(ctx context.Context, lease secretmodel.InstanceUnlockLease) (result identitymodel.DeviceKeyHandle, err error) {
	defer func() {
		err = keyServiceError(err)
		if err != nil && result != nil {
			result.Destroy()
			result = nil
		}
	}()
	h, err := s.openHandle(ctx, lease)
	if err != nil {
		return nil, err
	}
	accepted := false
	defer func() {
		if !accepted {
			h.Destroy()
		}
	}()
	// Preserve storage and revocation errors at the capability boundary.
	// A derivation adapter may classify an inner preflight failure as a KDF error.
	if err = h.check(h.life.ctx); err != nil {
		return nil, err
	}
	seed, err := h.life.Derive(secretmodel.PurposeDeviceAudit)
	seed.Destroy()
	if err != nil {
		return nil, err
	}
	if err = h.check(h.life.ctx); err != nil {
		return nil, err
	}
	accepted = true
	return h, nil
}

func (s deviceKeyService) borrowDevice(ctx context.Context, lease secretmodel.InstanceUnlockLease) (*cacheBorrow, error) {
	if s.r == nil || s.r.identity == nil {
		return nil, domaincore.ErrIdentityUnavailable
	}
	scope := instanceScope(lease.InstanceID)
	if err := s.r.checkScope(ctx, scope); err != nil {
		return nil, err
	}
	if err := lease.Validate(); err != nil {
		return nil, err
	}
	b, err := s.r.cache.borrow(ctx, scope, lease.Token)
	if err != nil {
		return nil, err
	}
	if b.entry.identity == nil || !slices.Contains(b.entry.policy.Purposes, secretmodel.PurposeDeviceAudit) {
		b.release()
		return nil, domaincore.ErrInvalidLease
	}
	return b, nil
}

// Private construction only. Open verifies the seed before publishing a
// capability. A one-shot round signer verifies it while signing the message.
func (s deviceKeyService) openHandle(ctx context.Context, lease secretmodel.InstanceUnlockLease) (*deviceKeyHandle, error) {
	if ctx == nil {
		return nil, domaincore.ErrInvalidArgument
	}
	deadline := time.Now().Add(keyHandleTimeout)
	b, err := s.borrowDevice(ctx, lease)
	if err != nil {
		return nil, err
	}
	// The IDK borrow checks the durable root directly before derivation.
	b.preflight = func(c context.Context) error { return s.r.identity.checkEntry(c, s.r, b.entry) }
	h := &deviceKeyHandle{r: s.r, borrow: b, identity: deviceIdentity(*b.entry.identity)}
	if !b.entry.expires.IsZero() && b.entry.expires.Before(deadline) {
		deadline = b.entry.expires
	}
	h.life = newPurposeHandle(ctx, b.Context(), deadline, b.entry.data, []secretmodel.SecretPurpose{secretmodel.PurposeDeviceAudit}, h.decrypt, b.release)
	return h, nil
}

// purposeHandle tracks plaintext until Cleared, including an active signature's
// SecretBytes.Use. This keeps the cache borrow alive for Seal/Close to drain.
// It is composed privately: callers cannot invoke its Derive method.
func (h *deviceKeyHandle) decrypt(_ secretmodel.SecretPurpose, out *secretmodel.SecretBytes) error {
	if err := h.checkLive(h.life.ctx); err != nil {
		return err
	}
	v := h.borrow.entry.identity
	temporary := newPurposeHandle(h.life.ctx, h.borrow.Context(), h.borrow.entry.expires, h.borrow.entry.data, []secretmodel.SecretPurpose{secretmodel.PurposeDeviceAudit}, func(p secretmodel.SecretPurpose, key *secretmodel.SecretBytes) error {
		return h.borrow.use(h.life.ctx, func(idk secretmodel.SecretBytes) error {
			var e error
			*key, e = h.r.instances.deriver.Derive(idk, h.borrow.entry.data, p)
			if e == nil && key.Len() != secretmodel.DataKeyBytes {
				return domaincore.ErrKeyDerivation
			}
			return e
		})
	}, func() {})
	defer temporary.Destroy()
	var err error
	*out, err = h.r.identity.decryptSeed(h.life.ctx, v.activeDeviceSecret, identityAAD(v.progress, v.deviceCredential.SecretRef), temporary, h.identity.PublicKey)
	if err != nil {
		return err
	}
	return h.check(h.life.ctx)
}

func (h *deviceKeyHandle) check(ctx context.Context) error {
	if err := h.checkLive(ctx); err != nil {
		return err
	}
	return h.r.identity.checkEntry(ctx, h.r, h.borrow.entry)
}

func (h *deviceKeyHandle) checkLive(ctx context.Context) error {
	if ctx == nil {
		return domaincore.ErrInvalidArgument
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := h.life.ctx.Err(); err != nil {
		return domaincore.ErrInvalidLease
	}
	if deadline, ok := h.life.ctx.Deadline(); ok && !time.Now().Before(deadline) {
		h.Destroy()
		return domaincore.ErrInvalidLease
	}
	if h.borrow.Context().Err() != nil {
		return domaincore.ErrInvalidLease
	}
	current, err := h.r.cache.current(h.borrow.entry.data.Scope)
	if err != nil {
		return err
	}
	if current != h.borrow.entry {
		return domaincore.ErrInvalidLease
	}
	return nil
}

func (h *deviceKeyHandle) Identity() identitymodel.DeviceIdentity { return h.identity }

func (h *deviceKeyHandle) Destroy() { h.life.Destroy() }

func (h *deviceKeyHandle) SignPeerEnvelope(ctx context.Context, message identitymodel.PeerEnvelope) (result identitymodel.SignedPeerEnvelope, err error) {
	defer func() {
		err = keyServiceError(err)
		if err != nil {
			result = identitymodel.SignedPeerEnvelope{}
		}
	}()
	if ctx == nil {
		return result, domaincore.ErrInvalidArgument
	}
	if !h.gate.TryLock() {
		return result, domaincore.ErrSecretInUse
	}
	defer h.gate.Unlock()
	finished := false
	defer func() {
		if !finished {
			h.Destroy()
		}
	}()
	if err = message.Validate(); err != nil {
		finished = true
		return result, err
	}
	if message.SenderInstanceID != h.identity.InstanceID || message.SenderRole != h.identity.NodeRole || message.SenderDeviceID != h.identity.DeviceID() || message.Header.Environment != h.identity.Environment || message.Header.KeyID != h.identity.KeyID || message.Header.CredentialVersion != h.identity.CredentialVersion {
		finished = true
		return result, domaincore.ErrIdentityKeyMismatch
	}
	op, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(h.life.ctx, cancel)
	defer stop()
	if err = h.check(op); err != nil {
		finished = true
		return result, err
	}
	// Caller cancellation is checked around synchronous decryption. The signing
	// adapter also receives a context linked to handle/lease revocation.
	seed, err := h.life.Derive(secretmodel.PurposeDeviceAudit)
	defer seed.Destroy()
	if err != nil {
		finished = true
		return result, err
	}
	if err = h.check(op); err != nil {
		finished = true
		return result, err
	}
	result, err = h.r.identity.signatures.SignPeerEnvelope(op, seed, message)
	if err == nil {
		err = h.check(op)
	}
	finished = true
	return result, err
}

func (*deviceKeyHandle) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("[REDACTED DEVICE KEY HANDLE]"))
}

func (*deviceKeyHandle) LogValue() slog.Value {
	return slog.StringValue("[REDACTED DEVICE KEY HANDLE]")
}

func (*deviceKeyHandle) MarshalJSON() ([]byte, error) { return nil, domaincore.ErrSecretEncoding }

func (*deviceKeyHandle) MarshalText() ([]byte, error) { return nil, domaincore.ErrSecretEncoding }

func (*deviceKeyHandle) MarshalBinary() ([]byte, error) { return nil, domaincore.ErrSecretEncoding }

func (*deviceKeyHandle) GobEncode() ([]byte, error) { return nil, domaincore.ErrSecretEncoding }

// SignBackupAccess signs only the concrete ciphertext operation. The active
// instance lease remains private and must permit device authentication.
func (r *KeyRuntime) SignBackupAccess(c context.Context, a recovery.Access) (identitymodel.SignedPeerEnvelope, error) {
	var zero identitymodel.SignedPeerEnvelope
	c = storageports.PeerAdmission(c)
	if !a.Valid() || r.identity == nil || !r.identity.role.Valid() {
		return zero, domaincore.ErrInvalidArgument
	}
	entry, e := r.cache.current(instanceScope(r.opts.InstanceID))
	if e != nil {
		return zero, e
	}
	if entry == nil {
		return zero, domaincore.ErrInstanceSealed
	}
	h, e := r.Devices().Open(c, secretmodel.InstanceUnlockLease{InstanceID: r.opts.InstanceID, Token: entry.token})
	if e != nil {
		return zero, e
	}
	defer h.Destroy()
	d := h.Identity()
	if a.Environment != d.Environment || a.Role != d.NodeRole || a.Action != "fetch" && a.Source != d.InstanceID {
		return zero, domaincore.ErrScopeMismatch
	}
	return h.SignPeerEnvelope(c, recovery.Message(d, a.Server, a.Wallet, "backup.access.v1", a.Digest(), a.Nonce, identitymodel.MessageTime(time.Now().UnixMilli())))
}

func (r *KeyRuntime) AttestBackupReadback(c context.Context, p recovery.Placement) (recovery.Placement, error) {
	var zero recovery.Placement
	c = storageports.PeerAdmission(c)
	if !p.Receipt.Object.Valid() || !recovery.ValidID(p.Profile) || p.Receipt.Object.Source != r.opts.InstanceID {
		return zero, domaincore.ErrScopeMismatch
	}
	entry, e := r.cache.current(instanceScope(r.opts.InstanceID))
	if e != nil {
		return zero, e
	}
	if entry == nil {
		return zero, domaincore.ErrInstanceSealed
	}
	h, e := r.Devices().Open(c, secretmodel.InstanceUnlockLease{InstanceID: r.opts.InstanceID, Token: entry.token})
	if e != nil {
		return zero, e
	}
	defer h.Destroy()
	p.Verifier = h.Identity()
	if p.Verifier.InstanceID != p.Receipt.Object.Source || p.Verifier.NodeRole != p.Receipt.Object.Role || p.Verifier.Environment != p.Receipt.Object.Environment {
		return zero, domaincore.ErrScopeMismatch
	}
	p.Verification, e = h.SignPeerEnvelope(c, p.VerificationMessage())
	return p, e
}
