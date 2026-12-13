//go:build linux || darwin

package local

import (
	"context"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	p "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	r "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/recovery"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
	"net/http"
)

type DeviceRecoveryCodec interface {
	DecodeFreeze([]byte) (r.Freeze, error)
	DecodeSignedRecoveryCommand([]byte) (identity.SignedRecoveryCommand, error)
}
type DeviceRecoveryActions interface {
	ConfirmCancellations(context.Context, r.CancellationBatch, identity.SignedRecoveryCommand, [][]byte) (p.Result, error)
	ReplaceLocal(context.Context, p.OwnerRequest, []byte, []byte) (p.Result, error)
	FreezeLocal(context.Context, r.Freeze, identity.SignedRecoveryCommand) (p.Result, error)
}

// RemoteDeviceRecoveryRoutes exposes only these individually authenticated actions.
func RemoteDeviceRecoveryRoutes(next http.Handler, n DeviceRecoveryActions, c DeviceRecoveryCodec, pc protocol.PeeringCodec, id protocol.CanonicalCodec, role core.NodeRole) http.Handler {
	handler := DeviceRecoveryRoutes(next, n, c, pc, id)
	return http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		if q.URL.Path == "/v1/admin/recovery/cancellations:confirm" || q.URL.Path == "/v1/admin/recovery/local:replace" || q.URL.Path == "/v1/admin/recovery/local:start" && role == core.RolePolicy {
			handler.ServeHTTP(w, q)
			return
		}
		next.ServeHTTP(w, q)
	})
}

func DeviceRecoveryRoutes(next http.Handler, n DeviceRecoveryActions, c DeviceRecoveryCodec, pc protocol.PeeringCodec, id protocol.CanonicalCodec) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		if q.URL.Path == "/v1/admin/recovery/cancellations:confirm" {
			if q.Method != "POST" {
				writeError(w, core.ErrNotFound)
				return
			}
			d, e := DecodeJSON[struct {
				Batch    r.CancellationBatch `json:"batch"`
				Proof    []byte              `json:"proof"`
				Receipts [][]byte            `json:"receipts,omitempty"`
			}](w, q, 2<<20)
			if e != nil {
				writeError(w, e)
				return
			}
			proof, e := c.DecodeSignedRecoveryCommand(d.Proof)
			if e != nil {
				writeError(w, e)
				return
			}
			out, e := n.ConfirmCancellations(q.Context(), d.Batch, proof, d.Receipts)
			if e != nil {
				writeError(w, e)
				return
			}
			writeJSON(w, 200, out)
			return
		}
		if q.URL.Path == "/v1/admin/recovery/local:replace" {
			if q.Method != "POST" {
				writeError(w, core.ErrNotFound)
				return
			}
			d, e := DecodeJSON[struct {
				Body    []byte    `json:"body"`
				Proof   []byte    `json:"proof"`
				Box     []byte    `json:"sealed_input"`
				Package []byte    `json:"package,omitempty"`
				Permit  *r.Permit `json:"permit,omitempty"`
			}](w, q, 131072)
			if e != nil {
				writeError(w, e)
				return
			}
			b, e := pc.DecodePeerCommand(d.Body)
			if e != nil || b.Action != p.ReplaceLocal {
				writeError(w, core.ErrInvalidArgument)
				return
			}
			pr, e := id.DecodeSignedOwnerCommand(d.Proof)
			if e != nil {
				writeError(w, e)
				return
			}
			var v p.Result
			if d.Permit != nil {
				fetch, ok := n.(interface {
					ReplaceRemote(context.Context, p.OwnerRequest, []byte, r.Permit) (p.Result, error)
				})
				if !ok || len(d.Package) != 0 {
					writeError(w, core.ErrInvalidArgument)
					return
				}
				v, e = fetch.ReplaceRemote(q.Context(), p.OwnerRequest{Body: b, Proof: pr}, d.Box, *d.Permit)
			} else {
				v, e = n.ReplaceLocal(q.Context(), p.OwnerRequest{Body: b, Proof: pr}, d.Box, d.Package)
			}
			if e != nil {
				writeError(w, e)
				return
			}
			writeJSON(w, 200, v)
			return
		}
		if q.URL.Path != "/v1/admin/recovery/local:start" {
			next.ServeHTTP(w, q)
			return
		}
		if q.Method != "POST" {
			writeError(w, core.ErrNotFound)
			return
		}
		d, e := DecodeJSON[signedBodyDTO](w, q, 16384)
		if e != nil {
			writeError(w, e)
			return
		}
		f, e := c.DecodeFreeze(d.Body)
		if e != nil {
			writeError(w, e)
			return
		}
		proof, e := c.DecodeSignedRecoveryCommand(d.Proof)
		if e != nil {
			writeError(w, e)
			return
		}
		out, e := n.FreezeLocal(q.Context(), f, proof)
		if e != nil {
			writeError(w, e)
			return
		}
		writeJSON(w, 200, out)
	})
}
