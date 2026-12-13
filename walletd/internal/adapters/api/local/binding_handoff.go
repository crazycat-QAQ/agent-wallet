//go:build linux || darwin

package local

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/management"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
	"net/http"
	"strings"
)

type HandoffActions interface {
	AgentEndpoint() (string, core.InstanceID)
	OwnerHandoff(context.Context, bool, []byte, identity.SignedOwnerCommand) (m.HandoffView, error)
	ClaimMaterial(context.Context, string) (identity.IdentityPublicKey, m.HandoffView, error)
	StorePossession(context.Context, string, string, []byte) (m.HandoffView, error)
}
type handoffOwnerDTO struct {
	Body  handoffBytes `json:"body"`
	Proof handoffBytes `json:"proof"`
}

func BindingOwnerRoutes(next http.Handler, s HandoffActions, id protocol.CanonicalCodec) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		if r.Method != "POST" || (path != "/v1/admin/agent-bindings:draft" && path != "/v1/admin/agent-bindings:read") {
			next.ServeHTTP(w, r)
			return
		}
		d, e := DecodeJSON[handoffOwnerDTO](w, r, 450000)
		if e != nil {
			writeError(w, e)
			return
		}
		proof, e := id.DecodeSignedOwnerCommand(d.Proof)
		if e != nil {
			writeError(w, e)
			return
		}
		v, e := s.OwnerHandoff(r.Context(), strings.HasSuffix(path, ":draft"), d.Body, proof)
		if e != nil {
			writeError(w, e)
			return
		}
		writeJSON(w, 200, v)
	})
}

type bindingChallengeDTO struct {
	Version     int    `json:"version"`
	Application string `json:"application_id"`
	Key         string `json:"key_id"`
}
type bindingClaimDTO struct {
	Version     int          `json:"version"`
	Application string       `json:"application_id"`
	Nonce       handoffBytes `json:"challenge"`
	Signature   handoffBytes `json:"signature"`
}
type bindingProveDTO struct {
	Version     int          `json:"version"`
	Application string       `json:"application_id"`
	Hash        string       `json:"manifest_hash"`
	Proof       handoffBytes `json:"proof"`
}

func bindingInput(version int, app string) error {
	if version != 1 || !core.ValidToken(app, core.MaxIdentifierBytes) {
		return core.ErrInvalidArgument
	}
	return nil
}
func BindingAgentRoutes(next http.Handler, s HandoffActions, codec challengeHasher) http.Handler {
	pool := newChallengePool(codec)
	if discovery, ok := s.(DiscoveryActions); ok {
		next = discoveryRoutes(next, discovery, pool)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			next.ServeHTTP(w, r)
			return
		}
		var out any
		var err error
		ctx := r.Context()
		switch r.URL.Path {
		case "/v1/agent/bindings:challenge":
			var d bindingChallengeDTO
			d, err = DecodeJSON[bindingChallengeDTO](w, r, 16384)
			if err == nil {
				err = bindingInput(d.Version, d.Application)
			}
			if err == nil {
				_, v, e := s.ClaimMaterial(ctx, d.Application)
				if e != nil {
					err = core.ErrAuthenticationFailed
				} else {
					env, instance := s.AgentEndpoint()
					out, err = pool.issue(ctx, env, string(instance), d.Application, d.Key, v.Expires)
				}
			}
		case "/v1/agent/bindings:claim":
			var d bindingClaimDTO
			d, err = DecodeJSON[bindingClaimDTO](w, r, 16384)
			if err == nil {
				err = bindingInput(d.Version, d.Application)
			}
			if err == nil {
				pub, v, e := s.ClaimMaterial(ctx, d.Application)
				if e != nil {
					err = core.ErrAuthenticationFailed
				} else {
					_, err = pool.consume(ctx, d.Application, d.Nonce, d.Signature, pub)
					out = v
				}
			}
		case "/v1/agent/bindings:prove":
			var d bindingProveDTO
			d, err = DecodeJSON[bindingProveDTO](w, r, 16384)
			if err == nil {
				err = bindingInput(d.Version, d.Application)
			}
			if err == nil {
				out, err = s.StorePossession(ctx, d.Application, d.Hash, d.Proof)
				if errors.Is(err, core.ErrNotFound) {
					err = core.ErrAuthenticationFailed
				}
			}
		default:
			next.ServeHTTP(w, r)
			return
		}
		if err != nil {
			if errors.Is(err, core.ErrResourceLimited) {
				w.Header().Set("Retry-After", "1")
			}
			writeError(w, err)
			return
		}
		writeJSON(w, 200, out)
	})
}

// A byte string on these endpoints has one padded standard Base64 representation.
type handoffBytes []byte

func (b *handoffBytes) UnmarshalJSON(raw []byte) error {
	var text string
	if json.Unmarshal(raw, &text) != nil || len(text) == 0 {
		return core.ErrInvalidMessageEncoding
	}
	v, e := base64.StdEncoding.Strict().DecodeString(text)
	if e != nil || base64.StdEncoding.EncodeToString(v) != text {
		return core.ErrInvalidMessageEncoding
	}
	*b = v
	return nil
}

type installationReader interface {
	InstallationLookup(context.Context, []byte, identity.SignedOwnerCommand) (m.InstallationResult, error)
}

func installationRoutes(next http.Handler, s installationReader, id protocol.CanonicalCodec) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		unlock := r.URL.Path == "/v1/admin/mpc-wallet-unlocks:read"
		if r.Method != "POST" || (!unlock && r.URL.Path != "/v1/admin/agent-bindings:installation") {
			next.ServeHTTP(w, r)
			return
		}
		d, e := DecodeJSON[handoffOwnerDTO](w, r, 16384)
		if e != nil {
			writeError(w, e)
			return
		}
		proof, e := id.DecodeSignedOwnerCommand(d.Proof)
		if e != nil {
			writeError(w, e)
			return
		}
		if unlock != (proof.Message.Header.BodyType == "mpc.wallet.unlock.read.v1") {
			writeError(w, core.ErrScopeMismatch)
			return
		}
		result, e := s.InstallationLookup(r.Context(), d.Body, proof)
		if e != nil {
			writeError(w, e)
			return
		}
		writeJSON(w, 200, result)
	})
}
