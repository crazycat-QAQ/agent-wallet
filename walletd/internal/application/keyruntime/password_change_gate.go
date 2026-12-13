package keyruntime

import (
	"context"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
)

type passwordActivation struct {
	scope            secretmodel.SecretScope
	id               domaincore.OperationID
	previous         domaincore.StateVersion
	oldHash, newHash [32]byte
	uncertain        bool
	rotation         *credentialRotationSource
	policy           *policyActivationSource
}

func scopesOverlap(a, b secretmodel.SecretScope) bool {
	return a.InstanceID == b.InstanceID && (a.Kind == secretmodel.ScopeInstance || b.Kind == secretmodel.ScopeInstance || a == b)
}

func (c *keyCache) changeBlockedLocked(scope secretmodel.SecretScope) error {
	for _, a := range c.changes {
		if a.scope.Kind == secretmodel.ScopeInstance || a.scope == scope {
			if a.uncertain {
				if a.policy != nil {
					return domaincore.ErrPolicyActivationUncertain
				}
				if a.rotation != nil {
					return domaincore.ErrCredentialRotationUncertain
				}
				return domaincore.ErrPasswordChangeUncertain
			}
			return domaincore.ErrSecretInUse
		}
	}
	return nil
}

func (c *keyCache) checkChangeScope(scope secretmodel.SecretScope) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return domaincore.ErrKeyRuntimeClosed
	}
	return c.changeBlockedLocked(scope)
}

func (c *keyCache) freezeChange(ctx context.Context, a *passwordActivation) (*passwordActivation, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, domaincore.ErrKeyRuntimeClosed
	}
	if err := ctx.Err(); err != nil {
		c.mu.Unlock()
		return nil, err
	}
	for _, other := range c.changes {
		if scopesOverlap(a.scope, other.scope) {
			err := domaincore.ErrSecretInUse
			if other.uncertain {
				err = domaincore.ErrPasswordChangeUncertain
				if other.policy != nil {
					err = domaincore.ErrPolicyActivationUncertain
				}
				if other.rotation != nil {
					err = domaincore.ErrCredentialRotationUncertain
				}
			}
			c.mu.Unlock()
			return nil, err
		}
	}
	if len(c.changes) >= maxPendingUnlocks {
		c.mu.Unlock()
		return nil, domaincore.ErrUnlockLimit
	}
	c.changes[a.scope] = a
	c.mu.Unlock()
	return a, nil
}

// Drain only after a fresh source/version check while the admission barrier is
// held. A stale prepared request must not revoke a winner's newly issued lease.
func (c *keyCache) drainChange(ctx context.Context, a *passwordActivation) error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return domaincore.ErrKeyRuntimeClosed
	}
	if err := ctx.Err(); err != nil {
		c.mu.Unlock()
		return err
	}
	if c.changes[a.scope] != a {
		c.mu.Unlock()
		return domaincore.ErrVersionConflict
	}
	var wait []<-chan struct{}
	for scope, e := range c.entries {
		if a.scope.Kind == secretmodel.ScopeInstance || a.scope == scope {
			wait = append(wait, e.done)
		}
	}
	for e := range c.retired {
		if a.scope.Kind == secretmodel.ScopeInstance || a.scope == e.data.Scope {
			wait = append(wait, e.done)
		}
	}
	c.revokeScopeLocked(a.scope)
	c.mu.Unlock()
	for _, done := range wait {
		select {
		case <-done:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

func (c *keyCache) finishChange(a *passwordActivation, uncertain bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.changes[a.scope] != a {
		return
	}
	if uncertain {
		a.uncertain = true
	} else {
		delete(c.changes, a.scope)
	}
}

func (c *keyCache) changeToResolve(scope secretmodel.SecretScope, id domaincore.OperationID) (*passwordActivation, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil, domaincore.ErrKeyRuntimeClosed
	}
	a := c.changes[scope]
	if a == nil {
		return nil, nil
	}
	if a.rotation != nil {
		return nil, domaincore.ErrCredentialRotationUncertain
	}
	if a.policy != nil {
		return nil, domaincore.ErrPolicyActivationUncertain
	}
	if !a.uncertain {
		return nil, domaincore.ErrSecretInUse
	}
	if a.id != id {
		return nil, domaincore.ErrIdempotencyConflict
	}
	return a, nil
}
