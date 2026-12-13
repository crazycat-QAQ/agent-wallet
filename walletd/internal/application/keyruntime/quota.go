package keyruntime

import (
	"context"
	"fmt"
	quotaapp "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/quota"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	secret "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	protocol "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"log/slog"
)

type authorizationAccess struct {
	base       *auditAccess
	signatures protocol.AuthorizationSignatures
}
type authorizationSigningSession struct {
	inner      *auditSigningSession
	signatures protocol.AuthorizationSignatures
}

func NewQuotaRuntime(r *KeyRuntime, s protocol.AuthorizationSignatures) (quotaapp.Runtime, error) {
	if r == nil || r.identity == nil || s == nil {
		return nil, core.ErrInvalidArgument
	}
	return &authorizationAccess{&auditAccess{r: r}, s}, nil
}
func (a *authorizationAccess) BeginQuota(ctx context.Context, lease secret.InstanceUnlockLease) (quotaapp.Session, error) {
	inner, e := a.base.beginEvent(ctx, lease, true)
	if e != nil {
		return nil, e
	}
	return &authorizationSigningSession{inner, a.signatures}, nil
}
func (s *authorizationSigningSession) Identity() model.Authority {
	i := s.inner.identity
	return model.Authority{InstanceID: i.InstanceID, Environment: i.Environment, Actor: i.Actor, DeviceID: s.inner.source.deviceCredential.Ref.DeviceID, KeyID: i.KeyID, Version: i.Version}
}
func (s *authorizationSigningSession) Close() { s.inner.Close() }
func (s *authorizationSigningSession) SignAuthorization(ctx context.Context, tx storage.TxPorts, r model.AuthorizationReceipt) (out model.SignedAuthorization, err error) {
	defer func() {
		err = keyServiceError(err)
		if err != nil {
			out = model.SignedAuthorization{}
		}
	}()
	if ctx == nil || tx == nil || r.Validate() != nil {
		return out, core.ErrInvalidArgument
	}
	h := s.inner
	if !h.gate.TryLock() {
		return out, core.ErrSecretInUse
	}
	defer h.gate.Unlock()
	id := s.Identity()
	if r.Reservation.Ref.Wallet.InstanceID != id.InstanceID || r.Authority.Actor != id.Actor || r.Reservation.Ref.Environment != id.Environment || r.Authority.KeyID != id.KeyID || r.Authority.Version != id.Version || r.Authority.DeviceID != id.DeviceID {
		return out, core.ErrScopeMismatch
	}
	op, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(h.life.ctx, cancel)
	defer stop()
	if err = h.check(op, tx); err != nil {
		return out, err
	}
	seed, err := h.life.Derive(secret.PurposeDeviceAudit)
	defer seed.Destroy()
	if err != nil {
		return out, err
	}
	out, err = s.signatures.SignAuthorization(op, seed, r)
	if err == nil {
		err = h.check(op, tx)
	}
	return
}
func (*authorizationSigningSession) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("[REDACTED QUOTA SESSION]"))
}
func (*authorizationSigningSession) LogValue() slog.Value {
	return slog.StringValue("[REDACTED QUOTA SESSION]")
}
func (*authorizationSigningSession) MarshalJSON() ([]byte, error) { return nil, core.ErrSecretEncoding }
func (*authorizationSigningSession) MarshalText() ([]byte, error) { return nil, core.ErrSecretEncoding }
func (*authorizationSigningSession) MarshalBinary() ([]byte, error) {
	return nil, core.ErrSecretEncoding
}
func (*authorizationSigningSession) GobEncode() ([]byte, error) { return nil, core.ErrSecretEncoding }
