package keyruntime

import (
	"context"
	"fmt"
	auditapp "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/audit"
	audit "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/audit"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secret "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	protocol "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"log/slog"
	"slices"
	"sync"
	"time"
)

type auditAccess struct {
	r          *KeyRuntime
	signatures protocol.AuditSignatures
}
type auditSigningSession struct {
	access   *auditAccess
	borrow   *cacheBorrow
	life     *purposeHandle
	source   identityCheckpoint
	identity auditapp.SigningIdentity
	gate     sync.Mutex
	device   bool
}

func NewAuditRuntime(r *KeyRuntime, s protocol.AuditSignatures) (auditapp.Runtime, error) {
	if r == nil || r.identity == nil || s == nil {
		return nil, core.ErrInvalidArgument
	}
	return &auditAccess{r, s}, nil
}
func (a *auditAccess) BeginAudit(ctx context.Context, lease secret.InstanceUnlockLease) (out auditapp.Session, err error) {
	s, e := a.beginEvent(ctx, lease, false)
	if e != nil {
		return nil, e
	}
	return s, nil
}
func (a *auditAccess) beginEvent(ctx context.Context, lease secret.InstanceUnlockLease, device bool) (out *auditSigningSession, err error) {
	defer func() {
		err = keyServiceError(err)
		if err != nil {
			out = nil
		}
	}()
	if ctx == nil || lease.Validate() != nil {
		return nil, core.ErrInvalidArgument
	}
	r := a.r
	if e := r.checkScope(ctx, instanceScope(lease.InstanceID)); e != nil {
		return nil, e
	}
	b, e := r.cache.borrow(ctx, instanceScope(lease.InstanceID), lease.Token)
	if e != nil {
		return nil, e
	}
	owned := true
	defer func() {
		if owned {
			b.release()
		}
	}()
	if e = r.checkRoot(ctx); e != nil {
		return nil, e
	}
	if b.entry.identity == nil || !slices.Contains(b.entry.policy.Purposes, secret.PurposeDeviceAudit) {
		return nil, core.ErrInvalidLease
	}
	v := *b.entry.identity
	s := &auditSigningSession{access: a, borrow: b, source: v, device: device, identity: auditapp.SigningIdentity{InstanceID: lease.InstanceID, Environment: v.progress.parent.Environment, Actor: v.progress.parent.NodeRole, KeyID: v.identity.AuditKeyID, Version: 1}}
	if device {
		s.identity.KeyID = v.deviceCredential.Key.KeyID
		s.identity.Version = core.StateVersion(v.deviceCredential.Ref.CredentialVersion)
	}
	expires := time.Now().Add(keyHandleTimeout)
	if !b.entry.expires.IsZero() && b.entry.expires.Before(expires) {
		expires = b.entry.expires
	}
	s.life = newPurposeHandle(ctx, b.Context(), expires, b.entry.data, []secret.SecretPurpose{secret.PurposeDeviceAudit}, s.decrypt, b.release)
	owned = false
	return s, nil
}
func (s *auditSigningSession) memory(ctx context.Context) error {
	if ctx == nil {
		return core.ErrInvalidArgument
	}
	if e := ctx.Err(); e != nil {
		return e
	}
	if e := s.life.ctx.Err(); e != nil {
		return core.ErrInvalidLease
	}
	if d, ok := s.life.ctx.Deadline(); ok && !time.Now().Before(d) {
		return core.ErrInvalidLease
	}
	if s.borrow.Context().Err() != nil {
		return core.ErrInvalidLease
	}
	current, e := s.access.r.cache.current(s.borrow.entry.data.Scope)
	if e != nil {
		return e
	}
	if current != s.borrow.entry {
		return core.ErrInvalidLease
	}
	return nil
}
func (s *auditSigningSession) check(ctx context.Context, tx storage.TxPorts) error {
	if e := s.memory(ctx); e != nil {
		return e
	}
	v, e := s.access.r.identity.readCheckpoint(ctx, tx, s.identity.InstanceID)
	if e != nil {
		return e
	}
	if sameIdentityCheckpoint(s.source, v) != nil {
		return core.ErrInvalidLease
	}
	return s.memory(ctx)
}
func (s *auditSigningSession) decrypt(_ secret.SecretPurpose, out *secret.SecretBytes) error {
	if e := s.memory(s.life.ctx); e != nil {
		return e
	}
	r := s.access.r
	temporary := newPurposeHandle(s.life.ctx, s.borrow.Context(), s.borrow.entry.expires, s.borrow.entry.data, []secret.SecretPurpose{secret.PurposeDeviceAudit}, func(p secret.SecretPurpose, key *secret.SecretBytes) error {
		return s.borrow.use(s.life.ctx, func(idk secret.SecretBytes) error {
			var e error
			*key, e = r.instances.deriver.Derive(idk, s.borrow.entry.data, p)
			return e
		})
	}, func() {})
	defer temporary.Destroy()
	var e error
	if s.device {
		*out, e = r.identity.decryptSeed(s.life.ctx, s.source.activeDeviceSecret, identityAAD(s.source.progress, s.source.deviceCredential.SecretRef), temporary, s.source.deviceCredential.Key.PublicKey)
	} else {
		*out, e = r.identity.decryptSeed(s.life.ctx, s.source.secrets[1], identityAAD(s.source.progress, s.source.identity.AuditSecret()), temporary, s.source.identity.AuditPublicKey)
	}
	if e != nil {
		return e
	}
	return s.memory(s.life.ctx)
}
func (s *auditSigningSession) Identity() auditapp.SigningIdentity { return s.identity }
func (s *auditSigningSession) Close()                             { s.life.Destroy() }
func (s *auditSigningSession) SignAudit(ctx context.Context, tx storage.TxPorts, e audit.Event) (out audit.SignedEvent, err error) {
	defer func() {
		err = keyServiceError(err)
		if err != nil {
			out = audit.SignedEvent{}
		}
	}()
	if tx == nil || ctx == nil || e.Validate() != nil {
		return out, core.ErrInvalidArgument
	}
	if !s.gate.TryLock() {
		return out, core.ErrSecretInUse
	}
	defer s.gate.Unlock()
	if e.Chain.Wallet.InstanceID != s.identity.InstanceID || e.Chain.Actor != s.identity.Actor || e.Chain.Environment != s.identity.Environment || e.KeyID != s.identity.KeyID || e.KeyVersion != s.identity.Version {
		return out, core.ErrScopeMismatch
	}
	op, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(s.life.ctx, cancel)
	defer stop()
	if err = s.check(op, tx); err != nil {
		return out, err
	}
	seed, err := s.life.Derive(secret.PurposeDeviceAudit)
	defer seed.Destroy()
	if err != nil {
		return out, err
	}
	out, err = s.access.signatures.SignAudit(op, seed, e)
	if err == nil {
		err = s.check(op, tx)
	}
	return
}
func (*auditSigningSession) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("[REDACTED AUDIT SESSION]"))
}
func (*auditSigningSession) LogValue() slog.Value {
	return slog.StringValue("[REDACTED AUDIT SESSION]")
}
func (*auditSigningSession) MarshalJSON() ([]byte, error)   { return nil, core.ErrSecretEncoding }
func (*auditSigningSession) MarshalText() ([]byte, error)   { return nil, core.ErrSecretEncoding }
func (*auditSigningSession) MarshalBinary() ([]byte, error) { return nil, core.ErrSecretEncoding }
func (*auditSigningSession) GobEncode() ([]byte, error)     { return nil, core.ErrSecretEncoding }
