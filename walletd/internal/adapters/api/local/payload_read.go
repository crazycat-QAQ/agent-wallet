//go:build linux || darwin

package local

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	secret "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	evmports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/evm"
	protocol "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
	"net/http"
	"strings"
)

type AgentPayloadReader interface {
	WithSignedPayload(context.Context, evm.PayloadReadBody, identity.SignedAgentRequest, func(context.Context, string, secret.SecretBytes) error) error
}

func NewPayloadRoutes(base Routes, s AgentPayloadReader, c evmports.PayloadReadCodec, id protocol.CanonicalCodec) (Routes, error) {
	if base.Agent == nil || s == nil || c == nil || id == nil {
		return Routes{}, core.ErrInvalidArgument
	}
	next := base.Agent
	base.Agent = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/v1/transactions/") || !strings.HasSuffix(r.URL.Path, "/signed-payload") {
			next.ServeHTTP(w, r)
			return
		}
		if r.Method != "GET" {
			writeError(w, core.ErrNotFound)
			return
		}
		request := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/transactions/"), "/signed-payload")
		if !core.ValidToken(request, core.MaxIdentifierBytes) || r.ContentLength != 0 || r.TransferEncoding != nil {
			writeError(w, core.ErrInvalidArgument)
			return
		}
		decode := func(name string) ([]byte, error) {
			v := r.Header.Values(name)
			if len(v) != 1 || len(v[0]) > 12000 {
				return nil, core.ErrInvalidMessageEncoding
			}
			raw, e := base64.StdEncoding.Strict().DecodeString(v[0])
			if e != nil {
				return nil, core.ErrInvalidMessageEncoding
			}
			return raw, nil
		}
		raw, e := decode("X-Wallet-Body")
		if e != nil {
			writeError(w, e)
			return
		}
		b, e := c.DecodePayloadRead(raw)
		if e != nil {
			writeError(w, e)
			return
		}
		if b.Ref.RequestID != request {
			writeError(w, core.ErrScopeMismatch)
			return
		}
		raw, e = decode("X-Wallet-Proof")
		if e != nil {
			writeError(w, e)
			return
		}
		p, e := id.DecodeSignedAgentRequest(raw)
		if e != nil {
			writeError(w, e)
			return
		}
		started := false
		e = s.WithSignedPayload(r.Context(), b, p, func(ctx context.Context, hash string, raw secret.SecretBytes) error {
			if e := ctx.Err(); e != nil {
				return e
			}
			return writeRawPayload(w, request, hash, raw, &started)
		})
		if e != nil && !started {
			writeError(w, e)
		}
	})
	return base, nil
}

func writeRawPayload(w http.ResponseWriter, request, hash string, raw secret.SecretBytes, started *bool) error {
	return raw.Use(func(value []byte) error {
		out := []byte(`{"request_id":"` + request + `","transaction_hash":"` + hash + `","raw_signed_transaction":"0x`)
		start := len(out)
		out = append(out, make([]byte, hex.EncodedLen(len(value)))...)
		hex.Encode(out[start:], value)
		out = append(out, []byte(`"}`)...)
		defer clear(out)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(200)
		*started = true
		_, e := w.Write(out)
		return e
	})
}
