package keyruntime

import (
	"context"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"sync"
	"time"
)

const maxCachedWallets = 128

const maxPendingUnlocks = 16

// Entirely private to KeyRuntime/KeyServices. No generic cache port exports raw
// IDK/WDK. One active grant per scope; entries own unwrapped material, borrows do not.
type keyCache struct {
	mu                      sync.Mutex
	id                      domaincore.InstanceID
	entries                 map[secretmodel.SecretScope]*cachedKey
	retired                 map[*cachedKey]struct{}
	pending                 map[secretmodel.SecretScope]*unlockAttempt
	changes                 map[secretmodel.SecretScope]*passwordActivation
	closed                  bool
	work                    map[*runtimeWork]struct{}
	inflight, borrows, uses int
	drained                 chan struct{}
	drainedClosed           bool
}

type cachedKey struct {
	cache                     *keyCache
	data                      secretmodel.DataKeyContext
	credential, walletVersion domaincore.StateVersion
	token                     [32]byte
	policy                    secretmodel.UnlockPolicy
	issued, expires           time.Time
	key                       secretmodel.SecretBytes
	ctx                       context.Context
	cancel                    context.CancelFunc
	timer                     *time.Timer
	revoked, busy, doneClosed bool
	refs                      int
	done                      chan struct{}
	mpc                       *cachedMPCGrant
	identity                  *identityCheckpoint
}

type unlockAttempt struct {
	scope    secretmodel.SecretScope
	root     *cachedKey
	ctx      context.Context
	cancel   context.CancelFunc
	mpc      *cachedMPCGrant
	identity *identityCheckpoint
}

func newKeyCache(id domaincore.InstanceID) *keyCache {
	return &keyCache{id: id, entries: make(map[secretmodel.SecretScope]*cachedKey), retired: make(map[*cachedKey]struct{}), pending: make(map[secretmodel.SecretScope]*unlockAttempt), changes: make(map[secretmodel.SecretScope]*passwordActivation), drained: make(chan struct{}), work: make(map[*runtimeWork]struct{})}
}

func (c *keyCache) rootScope() secretmodel.SecretScope {
	return secretmodel.SecretScope{Kind: secretmodel.ScopeInstance, InstanceID: c.id}
}

func (c *keyCache) drainLocked() {
	if c.closed && c.inflight == 0 && c.borrows == 0 && c.uses == 0 && !c.drainedClosed {
		c.drainedClosed = true
		close(c.drained)
	}
}

func (e *cachedKey) drainLocked() {
	if e.revoked && e.refs == 0 && !e.busy && !e.doneClosed {
		e.doneClosed = true
		close(e.done)
		delete(e.cache.retired, e)
	}
}

func (c *keyCache) revokeEntryLocked(e *cachedKey) {
	if e == nil || e.revoked {
		return
	}
	e.revoked = true
	if c.entries[e.data.Scope] == e {
		delete(c.entries, e.data.Scope)
	}
	if e.timer != nil {
		e.timer.Stop()
	}
	e.cancel()
	e.key.Destroy()
	e.drainLocked()
	if !e.doneClosed {
		c.retired[e] = struct{}{}
	}
}

func (c *keyCache) revokeAllLocked(skip *unlockAttempt) {
	for _, e := range c.entries {
		c.revokeEntryLocked(e)
	}
	for scope, a := range c.pending {
		if a != skip {
			a.cancel()
			delete(c.pending, scope)
		}
	}
}

func (c *keyCache) revokeScopeLocked(scope secretmodel.SecretScope) {
	if scope.Kind == secretmodel.ScopeInstance {
		c.revokeAllLocked(nil)
		return
	}
	c.revokeEntryLocked(c.entries[scope])
	if a := c.pending[scope]; a != nil {
		a.cancel()
		delete(c.pending, scope)
	}
}

func (c *keyCache) expireLocked() {
	now := time.Now()
	root := c.rootScope()
	if e := c.entries[root]; e != nil && !e.expires.IsZero() && !now.Before(e.expires) {
		// A fresh instance unseal verifies its own password. Only wallet
		// unlocks depend on the expiring instance lease.
		c.revokeAllLocked(c.pending[root])
		return
	}
	for _, e := range c.entries {
		if !e.expires.IsZero() && !now.Before(e.expires) {
			// A new wallet unlock authenticates independently under the live instance lease.
			c.revokeEntryLocked(e)
		}
	}
}

func (c *keyCache) begin(ctx context.Context, scope secretmodel.SecretScope) (*unlockAttempt, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil, domaincore.ErrKeyRuntimeClosed
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	c.expireLocked()
	if err := c.changeBlockedLocked(scope); err != nil {
		return nil, err
	}
	if c.inflight >= maxPendingUnlocks {
		return nil, domaincore.ErrUnlockLimit
	}
	if c.pending[scope] != nil {
		return nil, domaincore.ErrSecretInUse
	}
	var root *cachedKey
	if scope.Kind == secretmodel.ScopeWallet {
		root = c.entries[c.rootScope()]
		if root == nil {
			return nil, domaincore.ErrInstanceSealed
		}
		if c.entries[scope] == nil && len(c.entries) >= maxCachedWallets+1 {
			return nil, domaincore.ErrUnlockLimit
		}
	}
	op, cancel := context.WithCancel(ctx)
	a := &unlockAttempt{scope: scope, root: root, ctx: op, cancel: cancel}
	c.pending[scope] = a
	c.inflight++
	return a, nil
}

func (c *keyCache) finish(a *unlockAttempt) {
	c.mu.Lock()
	defer c.mu.Unlock()
	a.cancel()
	if c.pending[a.scope] == a {
		delete(c.pending, a.scope)
	}
	c.inflight--
	c.drainLocked()
}

// publish takes key ownership only on success. It cannot resurrect an attempt
// invalidated by Lock/Seal/Close, even if synchronous Argon2 ignored cancellation.
func (c *keyCache) publish(a *unlockAttempt, data secretmodel.DataKeyContext, credential, walletVersion domaincore.StateVersion, token [32]byte, policy secretmodel.UnlockPolicy, key secretmodel.SecretBytes) (*cachedKey, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil, domaincore.ErrKeyRuntimeClosed
	}
	c.expireLocked()
	if err := c.changeBlockedLocked(a.scope); err != nil {
		return nil, err
	}
	if err := a.ctx.Err(); err != nil {
		return nil, err
	}
	if c.pending[a.scope] != a || data.Scope != a.scope {
		return nil, domaincore.ErrInvalidLease
	}
	if token == [32]byte{} || key.Len() != secretmodel.DataKeyBytes {
		return nil, domaincore.ErrSecretCipher
	}
	for _, e := range c.entries {
		if e.token == token {
			return nil, domaincore.ErrEntropyFailure
		}
	}
	now := time.Now()
	expires := now.Add(policy.Duration)
	if policy.UntilSealed {
		expires = time.Time{}
	}
	if a.scope.Kind == secretmodel.ScopeWallet {
		root := c.entries[c.rootScope()]
		if root == nil || root != a.root {
			return nil, domaincore.ErrInstanceSealed
		}
		if !root.expires.IsZero() && root.expires.Before(expires) {
			expires = root.expires
		}
		if c.entries[a.scope] == nil && len(c.entries) >= maxCachedWallets+1 {
			return nil, domaincore.ErrUnlockLimit
		}
		c.revokeEntryLocked(c.entries[a.scope])
	} else {
		c.revokeAllLocked(a)
	}
	ctx, cancel := context.WithCancel(context.Background())
	e := &cachedKey{cache: c, data: data, credential: credential, walletVersion: walletVersion, token: token, policy: policy, issued: now, expires: expires, key: key, ctx: ctx, cancel: cancel, done: make(chan struct{}), identity: a.identity, mpc: a.mpc}
	c.entries[a.scope] = e
	if expires.IsZero() {
		return e, nil
	}
	e.timer = time.AfterFunc(time.Until(expires), func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		// A stopped timer may already be running. Never revoke a replacement.
		if c.entries[a.scope] == e {
			c.expireLocked()
		}
	})
	return e, nil
}

func (c *keyCache) current(scope secretmodel.SecretScope) (*cachedKey, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil, domaincore.ErrKeyRuntimeClosed
	}
	c.expireLocked()
	if err := c.changeBlockedLocked(scope); err != nil {
		return nil, err
	}
	return c.entries[scope], nil
}

func (c *keyCache) invalidate(e *cachedKey) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries[e.data.Scope] == e {
		c.revokeScopeLocked(e.data.Scope)
	}
}

func (c *keyCache) lock(ctx context.Context, scope secretmodel.SecretScope) error {
	c.mu.Lock()
	var wait []<-chan struct{}
	for key, e := range c.entries {
		if scope.Kind == secretmodel.ScopeInstance || key == scope {
			wait = append(wait, e.done)
		}
	}
	for e := range c.retired {
		if scope.Kind == secretmodel.ScopeInstance || e.data.Scope == scope {
			wait = append(wait, e.done)
		}
	}
	c.revokeScopeLocked(scope)
	for w := range c.work {
		if w.cancelOnLock && scopesOverlap(scope, w.scope) {
			w.cancel()
		}
	}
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

func (c *keyCache) close(ctx context.Context) error {
	c.mu.Lock()
	c.closed = true
	c.revokeAllLocked(nil)
	for w := range c.work {
		w.cancel()
	}
	c.drainLocked()
	done := c.drained
	c.mu.Unlock()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

type cacheBorrow struct {
	entry     *cachedKey
	ctx       context.Context
	cancel    context.CancelFunc
	closed    bool
	preflight func(context.Context) error
}

func (c *keyCache) borrow(ctx context.Context, scope secretmodel.SecretScope, token [32]byte) (*cacheBorrow, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil, domaincore.ErrKeyRuntimeClosed
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	c.expireLocked()
	if err := c.changeBlockedLocked(scope); err != nil {
		return nil, err
	}
	e := c.entries[scope]
	if e == nil || e.token != token {
		if scope.Kind == secretmodel.ScopeInstance {
			return nil, domaincore.ErrInstanceSealed
		}
		return nil, domaincore.ErrWalletLocked
	}
	if c.borrows >= 256 {
		return nil, domaincore.ErrUnlockLimit
	}
	child, cancel := context.WithCancel(e.ctx)
	b := &cacheBorrow{entry: e, ctx: child, cancel: cancel}
	e.refs++
	c.borrows++
	return b, nil
}

func (b *cacheBorrow) Context() context.Context { return b.ctx }

func (b *cacheBorrow) release() {
	c := b.entry.cache
	c.mu.Lock()
	defer c.mu.Unlock()
	if b.closed {
		return
	}
	b.closed = true
	b.cancel()
	b.entry.refs--
	c.borrows--
	b.entry.drainLocked()
	c.drainLocked()
}

func (b *cacheBorrow) invalidate() { b.entry.cache.invalidate(b.entry) }

func (b *cacheBorrow) use(ctx context.Context, fn func(secretmodel.SecretBytes) error) (err error) {
	if b.preflight != nil {
		if err = b.preflight(ctx); err != nil {
			return err
		}
	}
	c := b.entry.cache
	e := b.entry
	c.mu.Lock()
	c.expireLocked()
	if err := c.changeBlockedLocked(e.data.Scope); err != nil {
		c.mu.Unlock()
		return err
	}
	if b.closed || e.revoked || c.closed || b.ctx.Err() != nil {
		c.mu.Unlock()
		return domaincore.ErrInvalidLease
	}
	if err = ctx.Err(); err != nil {
		c.mu.Unlock()
		return err
	}
	if e.busy {
		c.mu.Unlock()
		return domaincore.ErrSecretInUse
	}
	e.busy = true
	c.uses++
	c.mu.Unlock()
	finished := false
	defer func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		e.busy = false
		c.uses--
		if !finished || e.key.Len() != secretmodel.DataKeyBytes {
			if c.entries[e.data.Scope] == e {
				c.revokeScopeLocked(e.data.Scope)
			}
		}
		c.expireLocked()
		if ctx.Err() != nil {
			err = ctx.Err()
		} else if b.closed || e.revoked || c.closed {
			err = domaincore.ErrInvalidLease
		}
		e.drainLocked()
		c.drainLocked()
	}()
	err = fn(e.key)
	finished = true
	return err
}

func (e *cachedKey) status() secretmodel.LockStatus {
	return secretmodel.LockStatus{Unlocked: true, IssuedAt: e.issued, ExpiresAt: e.expires, DataKeyVersion: e.data.DataKeyVersion, CredentialVersion: e.credential}
}

type runtimeWork struct {
	scope        secretmodel.SecretScope
	cancelOnLock bool
	ctx          context.Context
	cancel       context.CancelFunc
}

func (c *keyCache) startWork(ctx context.Context) (*runtimeWork, error) {
	return c.startWorkFor(ctx, secretmodel.SecretScope{}, false)
}

func (c *keyCache) startWorkFor(ctx context.Context, scope secretmodel.SecretScope, cancelOnLock bool) (*runtimeWork, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil, domaincore.ErrKeyRuntimeClosed
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if c.inflight >= maxPendingUnlocks {
		return nil, domaincore.ErrUnlockLimit
	}
	child, cancel := context.WithCancel(ctx)
	if cancelOnLock {
		if err := c.changeBlockedLocked(scope); err != nil {
			cancel()
			return nil, err
		}
	}
	w := &runtimeWork{ctx: child, cancel: cancel, scope: scope, cancelOnLock: cancelOnLock}
	c.work[w] = struct{}{}
	c.inflight++
	return w, nil
}

func (c *keyCache) finishWork(w *runtimeWork) {
	c.mu.Lock()
	defer c.mu.Unlock()
	w.cancel()
	delete(c.work, w)
	c.inflight--
	c.drainLocked()
}
