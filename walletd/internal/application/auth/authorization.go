package auth

import (
	"context"
	"errors"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	authports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/auth"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"slices"
	"time"
)

type APIAuthorizer struct {
	store storageports.UnitOfWork
	opts  AuthenticationOptions
	now   func() time.Time
}

var _ authports.APIAuthorizer = (*APIAuthorizer)(nil)

func NewAPIAuthorizer(store storageports.UnitOfWork, opts AuthenticationOptions) (*APIAuthorizer, error) {
	if store == nil || !opts.InstanceID.Valid() || !opts.NodeRole.Valid() {
		return nil, domaincore.ErrInvalidArgument
	}
	return &APIAuthorizer{store: store, opts: opts, now: time.Now}, nil
}

func authorizationError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.Canceled) {
		return context.Canceled
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return context.DeadlineExceeded
	}
	for _, code := range []error{domaincore.ErrAuthorizationDenied, domaincore.ErrAuthorizationUnavailable, domaincore.ErrInvalidArgument} {
		if errors.Is(err, code) {
			return code
		}
	}
	for _, code := range []error{domaincore.ErrAuthenticationFailed, domaincore.ErrAuthenticationExpired, domaincore.ErrNotFound, domaincore.ErrScopeMismatch, domaincore.ErrInvalidTransition} {
		if errors.Is(err, code) {
			return domaincore.ErrAuthorizationDenied
		}
	}
	return domaincore.ErrAuthorizationUnavailable
}

func (s *APIAuthorizer) requestAllowed(p *principalContext, action identitymodel.APIAction, target identitymodel.MessageResource) (identitymodel.APIPermission, error) {
	rule, ok := action.Permission()
	if !ok || target.Validate() != nil || target != p.resource || target.InstanceID != s.opts.InstanceID || p.registry != s.opts.InstanceID || !rule.AllowsRole(s.opts.NodeRole) || p.kind != rule.Principal || p.header.Domain != rule.Domain || p.header.BodyType != rule.BodyType || target.Kind != rule.ResourceKind {
		return identitymodel.APIPermission{}, domaincore.ErrAuthorizationDenied
	}
	if rule.Principal == identitymodel.PrincipalAgent && !slices.Contains(p.scopes, rule.AgentScope) {
		return identitymodel.APIPermission{}, domaincore.ErrAuthorizationDenied
	}
	if rule.Principal == identitymodel.PrincipalDevice && (p.role != rule.SenderRole || p.subject == p.registry) {
		return identitymodel.APIPermission{}, domaincore.ErrAuthorizationDenied
	}
	return rule, nil
}

// Authorize is read-only, including on repeated calls. No Handler or middleware
// can turn an error/unknown read commit into a successful authorization result.
func (s *APIAuthorizer) Authorize(ctx context.Context, principal identitymodel.PrincipalContext, action identitymodel.APIAction, target identitymodel.MessageResource) (err error) {
	defer func() { err = authorizationError(err) }()
	if ctx == nil {
		return domaincore.ErrInvalidArgument
	}
	if s == nil || s.store == nil || s.now == nil {
		return domaincore.ErrAuthorizationUnavailable
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	p, ok := principal.(*principalContext)
	if !ok || p == nil {
		return domaincore.ErrAuthorizationDenied
	}
	rule, err := s.requestAllowed(p, action, target)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, authenticationTimeout)
	defer cancel()
	err = s.store.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
		current, e := validateCurrentPrincipal(tx.Context(), tx, p, s.opts, s.now)
		if e != nil {
			return e
		}
		if rule.WalletMode != "" && current.wallet.Mode != rule.WalletMode {
			return domaincore.ErrAuthorizationDenied
		}
		return tx.Context().Err()
	})
	if err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	auth := Authenticators{now: s.now}
	return auth.window(p.issued, p.expiry)
}
