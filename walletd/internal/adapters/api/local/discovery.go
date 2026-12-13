//go:build linux || darwin

package local

import (
	"context"
	"encoding/hex"
	"errors"
	"net/http"
	"time"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
)

type DiscoveryActions interface {
	AgentEndpoint() (string, core.InstanceID)
	DiscoveryKey(context.Context, identity.SigningKeyID) (identity.IdentityPublicKey, error)
	DiscoverDetails(context.Context, identity.IdentityPublicKey, bool) ([]protocol.DiscoveryWallet, error)
	DiscoverAddresses(context.Context, identity.IdentityPublicKey, protocol.AddressQuery) ([]protocol.DiscoveryWallet, error)
	DiscoverLeases(context.Context, identity.IdentityPublicKey) ([]protocol.DiscoveryWallet, error)
	Discover(context.Context, identity.IdentityPublicKey) ([]protocol.DiscoveryWallet, error)
}
type discoveryRequest struct {
	Version int    `json:"version"`
	Key     string `json:"key_id"`
}
type discoveryList struct {
	Addresses     *protocol.AddressQuery `json:"address_query,omitempty"`
	IncludeRules  bool                   `json:"include_rules,omitempty"`
	IncludeLeases bool                   `json:"include_leases,omitempty"`
	Version       int                    `json:"version"`
	Key           string                 `json:"key_id"`
	Nonce         handoffBytes           `json:"challenge"`
	Signature     handoffBytes           `json:"signature"`
}

func discoveryRoutes(next http.Handler, s DiscoveryActions, pool *challengePool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			next.ServeHTTP(w, r)
			return
		}
		ctx := r.Context()
		switch r.URL.Path {
		case "/v1/agent/discovery:challenge":
			q, e := DecodeJSON[discoveryRequest](w, r, 16384)
			if e != nil {
				writeError(w, e)
				return
			}
			if q.Version != 1 {
				writeError(w, core.ErrInvalidArgument)
				return
			}
			env, instance := s.AgentEndpoint()
			v, e := pool.issue(ctx, env, string(instance), "", q.Key, time.Now().Add(time.Minute).UnixMilli())
			if e != nil {
				writeError(w, e)
				return
			}
			writeJSON(w, 200, v)
		case "/v1/agent/discovery:list":
			q, e := DecodeJSON[discoveryList](w, r, 16384)
			if e != nil {
				writeError(w, e)
				return
			}
			id, e := hex.DecodeString(q.Key)
			if q.Version != 1 || e != nil || len(id) != 32 || hex.EncodeToString(id) != q.Key {
				writeError(w, core.ErrInvalidArgument)
				return
			}
			pub, e := s.DiscoveryKey(ctx, identity.SigningKeyID(id))
			if errors.Is(e, core.ErrNotFound) || e == nil && identity.IdentityKeyID(pub) != identity.SigningKeyID(id) {
				e = core.ErrAuthenticationFailed
			}
			if e != nil {
				writeError(w, e)
				return
			}
			c, e := pool.consume(ctx, "", q.Nonce, q.Signature, pub)
			if e != nil {
				writeError(w, e)
				return
			}
			read := s.Discover
			if q.IncludeLeases {
				read = s.DiscoverLeases
			}
			var wallets []protocol.DiscoveryWallet
			if q.Addresses != nil {
				if q.IncludeLeases || q.IncludeRules {
					writeError(w, core.ErrInvalidArgument)
					return
				}
				wallets, e = s.DiscoverAddresses(ctx, pub, *q.Addresses)
			} else if q.IncludeRules {
				wallets, e = s.DiscoverDetails(ctx, pub, true)
			} else {
				wallets, e = read(ctx, pub)
			}
			if e != nil {
				writeError(w, e)
				return
			}
			now := time.Now().UnixMilli()
			if now < c.Issued || now >= c.Expires {
				writeError(w, core.ErrAuthenticationExpired)
				return
			}
			if wallets == nil {
				wallets = []protocol.DiscoveryWallet{}
			}
			writeJSON(w, 200, map[string]any{"version": 1, "environment": c.Environment, "instance_id": c.Instance, "key_id": c.Key, "challenge": c.Nonce, "observed_at": now, "wallets": wallets})
		default:
			next.ServeHTTP(w, r)
		}
	})
}
