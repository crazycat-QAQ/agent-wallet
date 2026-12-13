//go:build linux || darwin

package local

import (
	"context"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/management"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
	"net/http"
)

type InstanceUnsealer interface {
	Unseal(context.Context, model.Request, model.Input) (model.Result, error)
}

// This Policy route set cannot receive any wallet or Agent use case.
func NewInstanceAdminRoutes(s InstanceUnsealer, c protocol.ManagementCodec, id protocol.CanonicalCodec) (http.Handler, error) {
	if s == nil || c == nil || id == nil {
		return nil, core.ErrInvalidArgument
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/v1/admin/instance:unseal" {
			writeError(w, core.ErrNotFound)
			return
		}
		d, e := DecodeJSON[ownerDTO](w, r, 16384)
		if e != nil {
			writeError(w, e)
			return
		}
		defer d.clear()
		b, e := c.DecodeManagement(d.Body)
		if e != nil {
			writeError(w, e)
			return
		}
		if b.Action != identity.ActionInstanceUnseal {
			writeError(w, core.ErrScopeMismatch)
			return
		}
		p, e := id.DecodeSignedOwnerCommand(d.Proof)
		if e != nil {
			writeError(w, e)
			return
		}
		input, e := d.input()
		if e != nil {
			writeError(w, e)
			return
		}
		defer input.Destroy()
		out, e := s.Unseal(r.Context(), model.Request{Body: b, Proof: p}, input)
		if e != nil {
			writeError(w, e)
			return
		}
		writeJSON(w, 200, out)
	}), nil
}
