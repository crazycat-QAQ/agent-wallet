package operations

import (
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	op "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/operations"
	"log/slog"
	"sync"
	"time"
)

type bucket struct {
	resetAfter time.Duration
	tokens     float64
	last       time.Time
	active     int
}
type Limits struct {
	ShutdownCoordinator
	telemetry
	budgets [op.Resources]budget
	mu      sync.Mutex
	now     func() time.Time
	classes [op.Resources]bucket
	wallets map[string]*bucket
	active  int
}

// Capacity per second, burst capacity, and maximum in-flight calls per class.
type budget struct{ rate, burst, active int }

var budgets = [op.Resources]budget{{60, 120, 32}, {60, 120, 32}, {2, 8, 4}, {8, 16, 8}, {8, 32, 8}, {8, 24, 6}, {100, 200, 12}, {100, 200, 16}, {32, 64, 8}, {120, 240, 32}}

func NewLimits(now func() time.Time) *Limits {
	return &Limits{budgets: budgets, now: now, wallets: map[string]*bucket{}}
}
func (b *bucket) refill(now time.Time, p budget) {
	if b.last.IsZero() {
		b.tokens = float64(p.burst)
	} else if now.After(b.last) {
		b.tokens = min(float64(p.burst), b.tokens+now.Sub(b.last).Seconds()*float64(p.rate))
	}
	b.last = now
}
func (l *Limits) Acquire(r op.Resource, scope string) (func(), error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if r >= op.Resources {
		return nil, core.ErrInvalidArgument
	}
	if l.active >= 64 {
		l.limited[r].Add(1)
		return nil, core.ErrResourceLimited
	}
	now := l.now()
	p := l.budgets[r]
	b := &l.classes[r]
	if r == op.Wallet || r == op.Agent && scope != "" {
		if !core.ValidToken(scope, 128) {
			return nil, core.ErrScopeMismatch
		}
		scope = resourceNames[r] + "/" + scope
		b = l.wallets[scope]
		if b == nil {
			if len(l.wallets) >= 512 {
				for k, v := range l.wallets {
					if v.active == 0 && now.Sub(v.last) >= v.resetAfter {
						delete(l.wallets, k)
					}
				}
			}
			if len(l.wallets) >= 512 {
				l.limited[r].Add(1)
				return nil, core.ErrResourceLimited
			}
			b = &bucket{resetAfter: max(time.Minute, time.Second*time.Duration(p.burst)/time.Duration(p.rate))}
			l.wallets[scope] = b
		}
	}
	b.refill(now, p)
	if b.tokens < 1 || b.active >= p.active {
		l.limited[r].Add(1)
		return nil, core.ErrResourceLimited
	}
	b.tokens--
	b.active++
	l.active++
	return sync.OnceFunc(func() { l.mu.Lock(); b.active--; l.active--; l.mu.Unlock() }), nil
}

func ConfiguredLimits(overrides map[string]core.ResourceBudget, logger *slog.Logger, now func() time.Time) (*Limits, error) {
	if now == nil {
		return nil, core.ErrInvalidArgument
	}
	l := NewLimits(now)
	l.logger = logger
	if l.logger == nil {
		l.logger = slog.Default()
	}
	for name, b := range overrides {
		var r op.Resource
		switch name {
		case "ingress":
			r = op.Ingress
		case "agent":
			r = op.Agent
		case "auth":
			r = op.Auth
		case "wallet":
			r = op.Wallet
		case "mpc":
			r = op.MPC
		case "pairing":
			r = op.Pairing
		case "recovery":
			r = op.Recovery
		case "rpc":
			r = op.RPC
		case "key":
			r = op.Key
		case "outbox":
			r = op.Outbox
		default:
			return nil, core.ErrInvalidArgument
		}
		if !b.Valid() {
			return nil, core.ErrInvalidArgument
		}
		l.budgets[r] = budget{b.Rate, b.Burst, b.Active}
	}
	return l, nil
}
