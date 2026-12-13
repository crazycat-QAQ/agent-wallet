//go:build linux || darwin

package local

import (
	"context"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	ports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/evm"
	protocol "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
	"net/http"
	"strings"
	"time"
)

type OwnerTransactionReader interface {
	ReadOwnerTransaction(context.Context, evm.QueryBody, identity.SignedOwnerCommand) (evm.QueryResult, error)
}

func NewOwnerTransactionRoutes(base Routes, s OwnerTransactionReader, c ports.QueryCodec, id protocol.CanonicalCodec) (Routes, error) {
	if base.Admin == nil || s == nil || c == nil || id == nil {
		return Routes{}, core.ErrInvalidArgument
	}
	next := base.Admin
	base.Admin = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		request := strings.TrimPrefix(r.URL.Path, "/v1/admin/transactions/")
		if r.Method != "GET" || request == r.URL.Path || !core.ValidToken(request, 128) {
			next.ServeHTTP(w, r)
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
		if b.Action != identity.ActionOwnerTransactionRead || b.RequestID != request {
			writeError(w, core.ErrScopeMismatch)
			return
		}
		p, e := id.DecodeSignedOwnerCommand(proof)
		if e != nil {
			writeError(w, e)
			return
		}
		out, e := s.ReadOwnerTransaction(r.Context(), b, p)
		if e != nil {
			writeError(w, e)
			return
		}
		writeJSON(w, 200, out)
	})
	return base, nil
}

// Mounted only by A. Daily cancellation has no path to the wider Admin mux.
func RemoteCancelRoutes(next http.Handler, s interface {
	OwnerTransactionReader
	repairGrantWriter
}, queries ports.QueryCodec, variants ports.ReplacementCodec, id protocol.CanonicalCodec) (http.Handler, error) {
	if next == nil || variants == nil {
		return nil, core.ErrInvalidArgument
	}
	denied := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { writeError(w, core.ErrNotFound) })
	reads, e := NewOwnerTransactionRoutes(Routes{Admin: denied}, s, queries, id)
	if e != nil {
		return nil, e
	}
	surface := withRoutes(denied, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" {
			reads.Admin.ServeHTTP(w, r)
			return
		}
		tail := strings.TrimPrefix(r.URL.Path, "/v1/admin/transactions/")
		request, ok := strings.CutSuffix(tail, ":repair-grant")
		if r.Method != "POST" || !ok || !core.ValidToken(request, 128) {
			denied.ServeHTTP(w, r)
			return
		}
		dto, e := DecodeJSON[signedBodyDTO](w, r, 64<<10)
		if e != nil {
			writeError(w, e)
			return
		}
		proof, e := id.DecodeSignedOwnerCommand(dto.Proof)
		if e != nil {
			writeError(w, e)
			return
		}
		out, e := submitRepairGrant(r.Context(), s, variants, request, dto.Body, proof, true)
		if e != nil {
			writeError(w, e)
			return
		}
		writeJSON(w, 200, out)
	}), 30*time.Second)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/v1/admin/transactions/") {
			surface.ServeHTTP(w, r)
			return
		}
		next.ServeHTTP(w, r)
	}), nil
}
