//go:build linux || darwin

package local

import (
	"context"
	"encoding/base64"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	ports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/evm"
	protocol "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
	"net/http"
	"strings"
)

type AgentQueries interface {
	Query(context.Context, evm.QueryBody, identity.SignedAgentRequest) (evm.QueryResult, error)
}

func publicReadHeaders(r *http.Request) ([]byte, []byte, error) {
	if r.ContentLength != 0 || r.TransferEncoding != nil {
		return nil, nil, core.ErrInvalidArgument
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
	body, e := decode("X-Wallet-Body")
	if e != nil {
		return nil, nil, e
	}
	proof, e := decode("X-Wallet-Proof")
	return body, proof, e
}
func NewQueryRoutes(base Routes, s AgentQueries, c ports.QueryCodec, id protocol.CanonicalCodec) (Routes, error) {
	if base.Agent == nil || s == nil || c == nil || id == nil {
		return Routes{}, core.ErrInvalidArgument
	}
	next := base.Agent
	base.Agent = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		action := identity.ActionTransactionRead
		request := ""
		recognized := false
		switch path {
		case "/v1/quota":
			recognized = true
			action = identity.ActionTransactionQuota
		case "/v1/transactions":
			recognized = true
		case "/v1/events":
			recognized = true
			action = identity.ActionEventsRead
		default:
			if strings.HasPrefix(path, "/v1/transactions/") {
				request = strings.TrimPrefix(path, "/v1/transactions/")
				if strings.HasSuffix(request, "/wait") {
					action = identity.ActionTransactionWait
					request = strings.TrimSuffix(request, "/wait")
				}
				recognized = core.ValidToken(request, 128)
			}
		}
		if !recognized || r.Method != "GET" {
			next.ServeHTTP(w, r)
			return
		}
		if r.Method != "GET" {
			writeError(w, core.ErrNotFound)
			return
		}
		body, proof, e := publicReadHeaders(r)
		if e != nil {
			writeError(w, e)
			return
		}
		b, e := c.DecodeQuery(body)
		if e != nil {
			writeError(w, e)
			return
		}
		if b.Action != action || b.RequestID != request {
			writeError(w, core.ErrScopeMismatch)
			return
		}
		p, e := id.DecodeSignedAgentRequest(proof)
		if e != nil {
			writeError(w, e)
			return
		}
		out, e := s.Query(r.Context(), b, p)
		if e != nil {
			writeError(w, e)
			return
		}
		writeJSON(w, 200, out)
	})
	return base, nil
}
