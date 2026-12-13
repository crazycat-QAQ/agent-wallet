package keyruntime

import (
	"context"
	"fmt"
	journalapp "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/journal"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/journal"
	secret "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	protocol "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"log/slog"
)

type criticalAccess struct {
	base       *auditAccess
	signatures protocol.CriticalSignatures
}
type criticalSigningSession struct {
	inner      *auditSigningSession
	signatures protocol.CriticalSignatures
}

func NewJournalRuntime(r *KeyRuntime, s protocol.CriticalSignatures) (journalapp.Runtime, error) {
	if r == nil || r.identity == nil || s == nil {
		return nil, core.ErrInvalidArgument
	}
	return &criticalAccess{&auditAccess{r: r}, s}, nil
}
func (a *criticalAccess) BeginJournal(ctx context.Context, lease secret.InstanceUnlockLease) (journalapp.Session, error) {
	inner, e := a.base.beginEvent(ctx, lease, true)
	if e != nil {
		return nil, e
	}
	return &criticalSigningSession{inner, a.signatures}, nil
}
func (s *criticalSigningSession) Identity() model.Authority {
	i := s.inner.identity
	return model.Authority{InstanceID: i.InstanceID, Environment: i.Environment, Actor: i.Actor, DeviceID: s.inner.source.deviceCredential.Ref.DeviceID, KeyID: i.KeyID, Version: i.Version}
}
func (s *criticalSigningSession) Close() { s.inner.Close() }
func (s *criticalSigningSession) SignCritical(ctx context.Context, tx storage.TxPorts, r model.Record) (out model.SignedRecord, err error) {
	defer func() {
		err = keyServiceError(err)
		if err != nil {
			out = model.SignedRecord{}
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
	if r.Chain.Wallet.InstanceID != id.InstanceID || r.Chain.Actor != id.Actor || r.Chain.Environment != id.Environment || r.KeyID != id.KeyID || r.KeyVersion != id.Version || r.DeviceID != id.DeviceID {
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
	out, err = s.signatures.SignCritical(op, seed, r)
	if err == nil {
		err = h.check(op, tx)
	}
	return
}
func (*criticalSigningSession) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("[REDACTED JOURNAL SESSION]"))
}
func (*criticalSigningSession) LogValue() slog.Value {
	return slog.StringValue("[REDACTED JOURNAL SESSION]")
}
func (*criticalSigningSession) MarshalJSON() ([]byte, error)   { return nil, core.ErrSecretEncoding }
func (*criticalSigningSession) MarshalText() ([]byte, error)   { return nil, core.ErrSecretEncoding }
func (*criticalSigningSession) MarshalBinary() ([]byte, error) { return nil, core.ErrSecretEncoding }
func (*criticalSigningSession) GobEncode() ([]byte, error)     { return nil, core.ErrSecretEncoding }
