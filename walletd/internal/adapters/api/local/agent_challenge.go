//go:build linux || darwin

package local

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"net/http"
	"sync"
	"time"
)

type challengeHasher interface {
	AgentChallengeHash(string, string, []byte, []byte, int64, int64, string) ([32]byte, error)
}
type agentChallenge struct {
	Version     int    `json:"version"`
	Environment string `json:"environment"`
	Instance    string `json:"instance_id"`
	Application string `json:"application_id,omitempty"`
	Key         string `json:"key_id"`
	Nonce       []byte `json:"challenge"`
	Issued      int64  `json:"issued_at"`
	Expires     int64  `json:"expires_at"`
	client      challengeClient
}
type challengeClient struct {
	uid         uint32
	remote      bool
	certificate [32]byte
}
type tlsClientKey struct{}

func requestClient(ctx context.Context) (challengeClient, bool) {
	if c, ok := ctx.Value(tlsClientKey{}).(challengeClient); ok {
		return c, true
	}
	uid, ok := ctx.Value(socketUIDKey{}).(uint32)
	return challengeClient{uid: uid}, ok
}
func AgentHTTPSHandler(status StatusSource, development bool, agent http.Handler) http.Handler {
	handler := withRoutes(newRoleHandler(status, 30*time.Second, development, core.RoleLocal), agent, 30*time.Second)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.VerifiedChains[0]) == 0 {
			writeError(w, core.ErrAuthenticationFailed)
			return
		}
		client := challengeClient{remote: true, certificate: sha256.Sum256(r.TLS.VerifiedChains[0][0].Raw)}
		handler.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), tlsClientKey{}, client)))
	})
}

type challengeWindow struct {
	start int64
	count int
}
type challengePool struct {
	mu      sync.Mutex
	codec   challengeHasher
	open    map[[32]byte]agentChallenge
	windows map[challengeClient]challengeWindow
}

func newChallengePool(codec challengeHasher) *challengePool {
	return &challengePool{codec: codec, open: make(map[[32]byte]agentChallenge), windows: make(map[challengeClient]challengeWindow)}
}
func (p *challengePool) issue(ctx context.Context, environment, instance, app, key string, deadline int64) (agentChallenge, error) {
	var empty agentChallenge
	client, ok := requestClient(ctx)
	if !ok {
		return empty, core.ErrAuthenticationFailed
	}
	id, e := hex.DecodeString(key)
	if e != nil || len(id) != 32 || hex.EncodeToString(id) != key {
		return empty, core.ErrInvalidArgument
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now().UnixMilli()
	active := 0
	for n, c := range p.open {
		if now >= c.Expires {
			delete(p.open, n)
		} else if c.client == client {
			active++
		}
	}
	for k, w := range p.windows {
		if now-w.start >= 60000 {
			delete(p.windows, k)
		}
	}
	w := p.windows[client]
	if now-w.start >= 60000 {
		w = challengeWindow{start: now}
	}
	if len(p.open) >= 256 || active >= 64 || w.count >= 120 {
		return empty, core.ErrResourceLimited
	}
	expires := min(now+60000, deadline)
	if expires <= now {
		return empty, core.ErrAuthenticationFailed
	}
	var n [32]byte
	rand.Read(n[:])
	c := agentChallenge{1, environment, instance, app, key, n[:], now, expires, client}
	w.count++
	p.windows[client] = w
	p.open[n] = c
	return c, nil
}
func (p *challengePool) consume(ctx context.Context, app string, nonce, sig []byte, pub identity.IdentityPublicKey) (agentChallenge, error) {
	client, ok := requestClient(ctx)
	if !ok || len(nonce) != 32 || len(sig) != 64 {
		return agentChallenge{}, core.ErrAuthenticationFailed
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	c, ok := p.open[[32]byte(nonce)]
	now := time.Now().UnixMilli()
	id := identity.IdentityKeyID(pub)
	if !ok || c.client != client || c.Application != app || c.Key != hex.EncodeToString(id[:]) || now < c.Issued || now >= c.Expires {
		return agentChallenge{}, core.ErrAuthenticationFailed
	}
	h, e := p.codec.AgentChallengeHash(c.Environment, c.Instance, id[:], nonce, c.Issued, c.Expires, app)
	if e != nil || !ed25519.Verify(pub[:], h[:], sig) {
		return agentChallenge{}, core.ErrAuthenticationFailed
	}
	delete(p.open, [32]byte(nonce))
	return c, nil
}
