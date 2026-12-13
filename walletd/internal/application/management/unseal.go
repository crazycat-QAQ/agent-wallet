package management

import (
	"context"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/management"
	secret "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"time"
)

func (s *Service) Unseal(ctx context.Context, q model.Request, input model.Input) (out model.Result, err error) {
	defer func() {
		if err != nil {
			out = model.Result{}
		}
	}()
	if s == nil || ctx == nil || q.Body.Action != identity.ActionInstanceUnseal {
		return out, core.ErrInvalidArgument
	}
	if e := s.enter(ctx); e != nil {
		return out, e
	}
	defer s.leave()
	p, hash, e := s.owner(ctx, q)
	if e != nil {
		return out, e
	}
	if e := input.Validate(q.Body.Action); e != nil {
		return out, e
	}
	if input.Password.Len() == 0 {
		return out, core.ErrInvalidArgument
	}
	policy := secret.UnlockPolicy{Duration: time.Duration(q.Body.DurationSeconds) * time.Second, Purposes: []secret.SecretPurpose{secret.PurposeDeviceAudit, secret.PurposeMTLS, secret.PurposeInstanceAuthentication}}
	if e = s.d.InstanceLocker.ValidatePolicy(policy); e != nil {
		return out, e
	}
	if _, e = s.accept(ctx, q, p, hash, nil); e != nil {
		return out, e
	}
	lease, e := s.d.InstanceLocker.Unseal(ctx, q.Body.Instance, secret.UnlockRequest{Password: input.Password, Policy: policy})
	if e != nil {
		return out, e
	}
	// A secret/KDF result is not published into the service after expiry or
	// revocation. The real runtime independently checks its identity snapshot.
	if _, _, e = s.owner(ctx, q); e != nil {
		_ = s.d.InstanceLocker.Seal(context.Background(), q.Body.Instance)
		return out, e
	}
	s.instance = lease
	s.wallets = map[core.WalletRef]secret.WalletUnlockLease{}
	return model.Result{OperationID: q.Body.Operation, State: "UNSEALED"}, nil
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
