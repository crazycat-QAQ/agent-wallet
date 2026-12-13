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
)

type AgentReconciler interface {
	Reconcile(context.Context, evm.ReconcileBody, identity.SignedAgentRequest) (evm.ReconcileResult, error)
}

func NewReconcileRoutes(base Routes, s AgentReconciler, c ports.ReconcileRequestCodec, id protocol.CanonicalCodec) (Routes, error) {
	if base.Agent == nil || s == nil || c == nil || id == nil {
		return Routes{}, core.ErrInvalidArgument
	}
	next := base.Agent
	base.Agent = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/v1/transactions/") || !strings.HasSuffix(r.URL.Path, ":reconcile") {
			next.ServeHTTP(w, r)
			return
		}
		if r.Method != "POST" {
			writeError(w, core.ErrNotFound)
			return
		}
		request := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/transactions/"), ":reconcile")
		if !core.ValidToken(request, 128) {
			writeError(w, core.ErrInvalidArgument)
			return
		}
		d, e := DecodeJSON[signedBodyDTO](w, r, 16384)
		if e != nil {
			writeError(w, e)
			return
		}
		b, e := c.DecodeReconcile(d.Body)
		if e != nil {
			writeError(w, e)
			return
		}
		if b.Ref.RequestID != request {
			writeError(w, core.ErrScopeMismatch)
			return
		}
		p, e := id.DecodeSignedAgentRequest(d.Proof)
		if e != nil {
			writeError(w, e)
			return
		}
		out, e := s.Reconcile(r.Context(), b, p)
		if e != nil {
			writeError(w, e)
			return
		}
		writeJSON(w, 200, out)
	})
	return base, nil
}

type OwnerRepairReconciler interface {
	ReconcileRepairOwner(context.Context, evm.ReconcileBody, identity.SignedOwnerCommand) (evm.ReconcileResult, error)
}

func NewOwnerRepairReconcileRoutes(base Routes, s OwnerRepairReconciler, c ports.ReconcileRequestCodec, id protocol.CanonicalCodec) (Routes, error) {
	if base.Admin == nil || s == nil || c == nil || id == nil {
		return Routes{}, core.ErrInvalidArgument
	}
	next := base.Admin
	base.Admin = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/v1/admin/transactions/") || !strings.HasSuffix(r.URL.Path, ":reconcile-repair") {
			next.ServeHTTP(w, r)
			return
		}
		if r.Method != "POST" {
			writeError(w, core.ErrNotFound)
			return
		}
		request := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/admin/transactions/"), ":reconcile-repair")
		d, e := DecodeJSON[signedBodyDTO](w, r, 16384)
		if e != nil {
			writeError(w, e)
			return
		}
		b, e := c.DecodeReconcile(d.Body)
		if e != nil {
			writeError(w, e)
			return
		}
		if b.Ref.RequestID != request {
			writeError(w, core.ErrScopeMismatch)
			return
		}
		p, e := id.DecodeSignedOwnerCommand(d.Proof)
		if e != nil {
			writeError(w, e)
			return
		}
		out, e := s.ReconcileRepairOwner(r.Context(), b, p)
		if e != nil {
			writeError(w, e)
			return
		}
		writeJSON(w, 200, out)
	})
	return base, nil
}
