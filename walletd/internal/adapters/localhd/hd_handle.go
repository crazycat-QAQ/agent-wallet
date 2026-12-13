package localhd

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/btcsuite/btcd/btcutil/v2/hdkeychain"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	walletmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	walletports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/wallet"
)

const hdHandleTimeout = 30 * time.Second

// No exported method can borrow the SDK object. A shared state protects all
// copies, and destruction never races Zero against an active library operation.
type hdKeyLife struct {
	mu           sync.Mutex
	key          *hdkeychain.ExtendedKey
	guard        walletports.HDKeyGuard
	ctx          context.Context
	cancel       context.CancelFunc
	stopGuard    func() bool
	stopContext  func() bool
	busy, closed bool
	cleared      chan struct{}
}

type rootKeyHandle struct {
	*hdKeyLife
	binding  walletmodel.RootKeyBinding
	identity walletmodel.LocalHDRootIdentity
}

type childKeyHandle struct {
	*hdKeyLife
	binding walletmodel.ChildKeyBinding
}

var _ walletmodel.RootKeyHandle = (*rootKeyHandle)(nil)
var _ walletmodel.ChildKeyHandle = (*childKeyHandle)(nil)

func (h *rootKeyHandle) RootBinding() walletmodel.RootKeyBinding    { return h.binding }
func (h *childKeyHandle) ChildBinding() walletmodel.ChildKeyBinding { return h.binding }

func newHDKeyLife(ctx context.Context, key *hdkeychain.ExtendedKey, guard walletports.HDKeyGuard) *hdKeyLife {
	ctx, cancel := context.WithTimeout(ctx, hdHandleTimeout)
	h := &hdKeyLife{key: key, guard: guard, ctx: ctx, cancel: cancel, cleared: make(chan struct{})}
	h.mu.Lock()
	h.stopGuard = context.AfterFunc(guard.Context(), h.Destroy)
	h.stopContext = context.AfterFunc(ctx, h.Destroy)
	h.mu.Unlock()
	return h
}

func (h *hdKeyLife) begin(ctx context.Context) (*hdkeychain.ExtendedKey, error) {
	if ctx == nil {
		return nil, domaincore.ErrInvalidArgument
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return nil, domaincore.ErrSecretDestroyed
	}
	if h.busy {
		return nil, domaincore.ErrSecretInUse
	}
	if err := h.contexts(ctx); err != nil {
		return nil, err
	}
	h.busy = true
	return h.key, nil
}

func (h *hdKeyLife) end() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.busy = false
	h.clearLocked()
}

func (h *hdKeyLife) contexts(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := h.ctx.Err(); err != nil {
		return err
	}
	if h.guard.Context().Err() != nil {
		return domaincore.ErrInvalidLease
	}
	return nil
}

func (h *hdKeyLife) check(ctx context.Context) error {
	if err := h.contexts(ctx); err != nil {
		return err
	}
	if err := h.guard.Check(ctx); err != nil {
		h.Destroy()
		return hdError(err)
	}
	return h.contexts(ctx)
}

func (h *hdKeyLife) clearLocked() {
	if h.closed && !h.busy && h.key != nil {
		h.key.Zero()
		h.key = nil
		close(h.cleared)
	}
}

func (h *hdKeyLife) Destroy() {
	h.mu.Lock()
	h.closed = true
	h.cancel()
	h.clearLocked()
	stopGuard, stopContext := h.stopGuard, h.stopContext
	h.mu.Unlock()
	if stopGuard != nil {
		stopGuard()
	}
	if stopContext != nil {
		stopContext()
	}
}

func (h *hdKeyLife) Cleared() <-chan struct{}     { return h.cleared }
func (*hdKeyLife) Format(s fmt.State, _ rune)     { _, _ = s.Write([]byte("[REDACTED HD KEY HANDLE]")) }
func (*hdKeyLife) LogValue() slog.Value           { return slog.StringValue("[REDACTED HD KEY HANDLE]") }
func (*hdKeyLife) MarshalJSON() ([]byte, error)   { return nil, domaincore.ErrSecretEncoding }
func (*hdKeyLife) MarshalText() ([]byte, error)   { return nil, domaincore.ErrSecretEncoding }
func (*hdKeyLife) MarshalBinary() ([]byte, error) { return nil, domaincore.ErrSecretEncoding }
func (*hdKeyLife) GobEncode() ([]byte, error)     { return nil, domaincore.ErrSecretEncoding }

// Adapter-private seam for gated signing and lifecycle tests. It is not
// a method of ChildKeyHandle and cannot be called by Application/transport code.
func (h *childKeyHandle) use(ctx context.Context, fn func(*hdkeychain.ExtendedKey) error) (err error) {
	if fn == nil {
		return domaincore.ErrInvalidArgument
	}
	key, err := h.begin(ctx)
	if err != nil {
		return err
	}
	defer h.end()
	defer func() { err = hdError(err) }()
	if err = h.check(ctx); err != nil {
		return err
	}
	if err = fn(key); err != nil {
		return err
	}
	return h.check(ctx)
}
