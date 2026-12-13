// Package pairing coordinates instance-level Owner management and device trust.
// It has no wallet, quota, nonce or signing service dependency.
package pairing

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/management"
	paired "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	wm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/auth"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/keys"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"log/slog"
	"time"
)

type Dependencies struct {
	Sessions     *Sessions
	Instance     core.InstanceID
	Environment  string
	Authenticate auth.OwnerAuthenticator
	Authorize    auth.APIAuthorizer
	Replay       auth.ReplayGuard
	Codec        protocol.ManagementCodec
	Locker       keys.InstanceLocker
}
type Service struct {
	d        Dependencies
	serial   chan struct{}
	instance secret.InstanceUnlockLease
}

func New(d Dependencies) (*Service, error) {
	if !d.Instance.Valid() || !core.ValidToken(d.Environment, core.MaxEnvironmentBytes) || d.Authenticate == nil || d.Authorize == nil || d.Replay == nil || d.Codec == nil || d.Locker == nil {
		return nil, core.ErrInvalidArgument
	}
	return &Service{d: d, serial: make(chan struct{}, 1)}, nil
}

// The generic Operation records acceptance only. Every retry still verifies the
// password. A lease is published only after current Owner revalidation.
func (s *Service) Unseal(ctx context.Context, q model.Request, input model.Input) (model.Result, error) {
	if s == nil || ctx == nil || q.Body.Validate() != nil || q.Body.Action != identity.ActionInstanceUnseal || q.Body.Instance != s.d.Instance || q.Body.Environment != s.d.Environment || input.Validate(q.Body.Action) != nil || input.Password.Len() == 0 {
		return model.Result{}, core.ErrInvalidArgument
	}
	select {
	case s.serial <- struct{}{}:
		defer func() { <-s.serial }()
	case <-ctx.Done():
		return model.Result{}, ctx.Err()
	}
	hash, e := s.d.Codec.HashManagement(q.Body)
	if e != nil {
		return model.Result{}, e
	}
	h := q.Proof.Message.Header
	rule, _ := identity.ActionInstanceUnseal.Permission()
	if h.BodyHash != hash || h.BodyType != rule.BodyType || h.Resource != q.Body.Resource() || h.Environment != s.d.Environment || q.Proof.Message.Request.RequestID != string(q.Body.Operation) {
		return model.Result{}, core.ErrAuthenticationFailed
	}
	check := func() (identity.PrincipalContext, error) {
		p, e := s.d.Authenticate.VerifyOwnerCommand(ctx, q.Proof)
		if e != nil {
			return nil, e
		}
		if e = s.d.Authorize.Authorize(ctx, p, identity.ActionInstanceUnseal, q.Body.Resource()); e != nil {
			return nil, e
		}
		return p, nil
	}
	p, e := check()
	if e != nil {
		return model.Result{}, e
	}
	policy := secret.UnlockPolicy{Duration: time.Duration(q.Body.DurationSeconds) * time.Second, Purposes: []secret.SecretPurpose{secret.PurposeDeviceAudit, secret.PurposeMTLS, secret.PurposeInstanceAuthentication}}
	if e = s.d.Locker.ValidatePolicy(policy); e != nil {
		return model.Result{}, e
	}
	_, e = s.d.Replay.Execute(ctx, p, identity.ReplayExecution{OperationID: q.Body.Operation, BodyType: h.BodyType, BodyHash: hash}, func(_ context.Context, _ storage.TxPorts, _ core.OperationRef) ([]byte, error) {
		return json.Marshal(model.Ack{OperationID: q.Body.Operation, BodyHash: hash})
	})
	if e != nil {
		return model.Result{}, e
	}
	lease, e := s.d.Locker.Unseal(ctx, s.d.Instance, secret.UnlockRequest{Password: input.Password, Policy: policy})
	if e != nil {
		return model.Result{}, e
	}
	if _, e = check(); e != nil {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = s.d.Locker.Seal(cleanup, s.d.Instance)
		return model.Result{}, e
	}
	s.instance = lease
	return model.Result{OperationID: q.Body.Operation, State: "UNSEALED"}, nil
}
func (*Service) Format(s fmt.State, _ rune)   { _, _ = s.Write([]byte("[REDACTED PAIRING SERVICE]")) }
func (*Service) LogValue() slog.Value         { return slog.StringValue("[REDACTED PAIRING SERVICE]") }
func (*Service) MarshalJSON() ([]byte, error) { return nil, core.ErrSecretEncoding }
func (*Service) MarshalText() ([]byte, error) { return nil, core.ErrSecretEncoding }

func (s *Service) PreparePairing(ctx context.Context, q paired.DraftRequest) (paired.View, error) {
	if s == nil || ctx == nil || s.d.Sessions == nil {
		return paired.View{}, core.ErrInvalidArgument
	}
	select {
	case s.serial <- struct{}{}:
		defer func() { <-s.serial }()
	case <-ctx.Done():
		return paired.View{}, ctx.Err()
	}
	return s.d.Sessions.Prepare(ctx, s.instance, q)
}
func (s *Service) ReadPairing(ctx context.Context, q paired.ReadRequest) (paired.View, error) {
	if s == nil || ctx == nil || s.d.Sessions == nil {
		return paired.View{}, core.ErrInvalidArgument
	}
	select {
	case s.serial <- struct{}{}:
		defer func() { <-s.serial }()
	case <-ctx.Done():
		return paired.View{}, ctx.Err()
	}
	return s.d.Sessions.Read(ctx, s.instance, q)
}

func (s *Service) SubmitOwnerTask(ctx context.Context, q paired.SignedTask) (paired.TaskRecord, error) {
	if s == nil || ctx == nil || s.d.Sessions == nil {
		return paired.TaskRecord{}, core.ErrInvalidArgument
	}
	select {
	case s.serial <- struct{}{}:
	case <-ctx.Done():
		return paired.TaskRecord{}, ctx.Err()
	}
	lease := s.instance
	<-s.serial
	return s.d.Sessions.SubmitTask(ctx, lease, q)
}

func (s *Service) ReceiveTaskInput(ctx context.Context, q paired.SignedTask, box []byte) (paired.TaskRecord, error) {
	return s.TaskParticipant().ReceiveInput(ctx, q, box)
}
func (s *Service) ExportTaskBackup(ctx context.Context, q paired.SignedTask, proof identity.SignedOwnerCommand, box []byte) (wm.ConfigBackup, error) {
	return s.TaskParticipant().ExportBackup(ctx, q, proof, box)
}

// InstallStartupLease publishes the capability produced by protected process startup.
func (s *Service) InstallStartupLease(ctx context.Context, l secret.InstanceUnlockLease) error {
	if l.Validate() != nil || l.InstanceID != s.d.Instance {
		return core.ErrInvalidLease
	}
	select {
	case s.serial <- struct{}{}:
		defer func() { <-s.serial }()
	case <-ctx.Done():
		return ctx.Err()
	}
	s.instance = l
	return nil
}
