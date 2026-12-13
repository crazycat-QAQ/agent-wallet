package keyruntime

import (
	"context"
	"fmt"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"log/slog"
	"slices"
	"sync"
	"time"
)

const maxOutstandingPurposeKeys = 16

const keyHandleTimeout = 30 * time.Second

// Shared lifetime mechanics only. Each scoped wrapper supplies its own
// authorization/derivation function; no raw data-key bytes are stored here.
type purposeHandle struct {
	data                    secretmodel.DataKeyContext
	purposes                []secretmodel.SecretPurpose
	deriveKey               func(secretmodel.SecretPurpose, *secretmodel.SecretBytes) error
	release                 func()
	ctx                     context.Context
	cancel                  context.CancelFunc
	mu                      sync.Mutex
	releaseOnce             sync.Once
	closed, busy, draining  bool
	derived                 []secretmodel.SecretBytes
	stopBorrow, stopContext func() bool
}

func newPurposeHandle(parent, revocation context.Context, expires time.Time, data secretmodel.DataKeyContext, purposes []secretmodel.SecretPurpose, derive func(secretmodel.SecretPurpose, *secretmodel.SecretBytes) error, release func()) *purposeHandle {
	deadline := time.Now().Add(keyHandleTimeout)
	if !expires.IsZero() && expires.Before(deadline) {
		deadline = expires
	}
	ctx, cancel := context.WithDeadline(parent, deadline)
	h := &purposeHandle{data: data, purposes: slices.Clone(purposes), deriveKey: derive, release: release, ctx: ctx, cancel: cancel}
	// Already-cancelled contexts can invoke Destroy during registration.
	h.mu.Lock()
	h.stopBorrow = context.AfterFunc(revocation, h.Destroy)
	h.stopContext = context.AfterFunc(ctx, h.Destroy)
	h.mu.Unlock()
	return h
}

func (h *purposeHandle) Scope() secretmodel.SecretScope { return h.data.Scope }

func (h *purposeHandle) KeyVersion() secretmodel.DataKeyVersion { return h.data.DataKeyVersion }

func (h *purposeHandle) Derive(purpose secretmodel.SecretPurpose) (result secretmodel.SecretBytes, err error) {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return result, domaincore.ErrSecretDestroyed
	}
	if h.busy {
		h.mu.Unlock()
		return result, domaincore.ErrSecretInUse
	}
	if purpose.ScopeKind() != h.data.Scope.Kind {
		h.mu.Unlock()
		return result, domaincore.ErrScopeMismatch
	}
	if !slices.Contains(h.purposes, purpose) {
		h.mu.Unlock()
		return result, domaincore.ErrInvalidLease
	}
	h.derived = slices.DeleteFunc(h.derived, purposeKeyCleared)
	if len(h.derived) >= maxOutstandingPurposeKeys {
		h.mu.Unlock()
		return result, domaincore.ErrSecretInUse
	}
	h.busy = true
	h.mu.Unlock()
	completed := false
	defer func() {
		err = keyServiceError(err)
		h.mu.Lock()
		if !completed {
			result.Destroy()
			h.trackUnclearedLocked(result)
			h.busy = false
			h.mu.Unlock()
			h.Destroy()
			return
		}
		if h.closed && err == nil {
			err = domaincore.ErrSecretDestroyed
		}
		if err == nil {
			err = h.ctx.Err()
		}
		if err != nil {
			result.Destroy()
			h.trackUnclearedLocked(result)
			result = secretmodel.SecretBytes{}
		} else {
			h.derived = append(h.derived, result)
		}
		h.busy = false
		closed := h.closed
		h.mu.Unlock()
		if closed {
			h.releaseAfterCleared()
		}
	}()
	err = h.deriveKey(purpose, &result)
	completed = true
	return result, err
}

func (h *purposeHandle) Destroy() {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		h.releaseAfterCleared()
		return
	}
	h.closed = true
	for _, key := range h.derived {
		key.Destroy()
	}
	stopBorrow, stopContext := h.stopBorrow, h.stopContext
	h.mu.Unlock()
	if stopBorrow != nil {
		stopBorrow()
	}
	if stopContext != nil {
		stopContext()
	}
	h.cancel()
	h.releaseAfterCleared()
}

func purposeKeyCleared(key secretmodel.SecretBytes) bool {
	select {
	case <-key.Cleared():
		return true
	default:
		return false
	}
}

// Failed or interrupted derivations can still produce material before returning
// an error/panic/Goexit. Keep ownership until any active Use has really unwound.
func (h *purposeHandle) trackUnclearedLocked(key secretmodel.SecretBytes) {
	if !purposeKeyCleared(key) {
		h.derived = append(h.derived, key)
	}
}

// Destroy remains non-blocking, including when called from a derived key's Use.
// A closed handle retains its cache borrow until all owned buffers are cleared.
// At most one waiter exists per handle; retained borrows continue to count toward
// the runtime's 256-borrow limit and each handle holds at most 16 purpose keys.
func (h *purposeHandle) releaseAfterCleared() {
	h.mu.Lock()
	if !h.closed || h.busy || h.draining {
		h.mu.Unlock()
		return
	}
	h.draining = true
	keys := h.derived
	h.derived = nil
	h.mu.Unlock()
	keys = slices.DeleteFunc(keys, purposeKeyCleared)
	if len(keys) == 0 {
		h.releaseOnce.Do(h.release)
		return
	}
	go func() {
		for _, key := range keys {
			<-key.Cleared()
		}
		h.releaseOnce.Do(h.release)
	}()
}

func (*purposeHandle) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("[REDACTED DATA KEY HANDLE]"))
}

func (*purposeHandle) LogValue() slog.Value {
	return slog.StringValue("[REDACTED DATA KEY HANDLE]")
}

func (*purposeHandle) MarshalJSON() ([]byte, error) { return nil, domaincore.ErrSecretEncoding }

func (*purposeHandle) MarshalText() ([]byte, error) { return nil, domaincore.ErrSecretEncoding }

func (*purposeHandle) MarshalBinary() ([]byte, error) { return nil, domaincore.ErrSecretEncoding }

func (*purposeHandle) GobEncode() ([]byte, error) { return nil, domaincore.ErrSecretEncoding }
