//go:build linux || darwin

package local

import (
	"context"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	op "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/operations"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
	"net/http"
	"strings"
)

type PeerControls interface {
	PeerControl(context.Context, peering.OwnerRequest) (peering.Result, error)
}

func NewPeerAdminRoutes(next http.Handler, s PeerControls, c protocol.PeeringCodec, id protocol.CanonicalCodec) (http.Handler, error) {
	if next == nil || s == nil || c == nil || id == nil {
		return nil, core.ErrInvalidArgument
	}
	return peerAdminHandler(next, s, c, id, false), nil
}
func peerAdminHandler(next http.Handler, s PeerControls, c protocol.PeeringCodec, id protocol.CanonicalCodec, remote bool) http.Handler {
	if lookup, ok := s.(installationReader); ok {
		next = installationRoutes(next, lookup, id)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		walletID, refresh := strings.CutSuffix(strings.TrimPrefix(r.URL.Path, "/v1/admin/wallets/"), ":refresh")
		refresh = refresh && strings.HasPrefix(r.URL.Path, "/v1/admin/wallets/")
		if !refresh && r.URL.Path != "/v1/admin/peer-control" {
			next.ServeHTTP(w, r)
			return
		}
		if r.Method != "POST" {
			writeError(w, core.ErrNotFound)
			return
		}
		type delivery struct {
			Body  []byte `json:"body"`
			Proof []byte `json:"proof"`
			Box   []byte `json:"sealed_input,omitempty"`
		}
		d, e := DecodeJSON[delivery](w, r, 131072)
		if e != nil {
			writeError(w, e)
			return
		}
		b, e := c.DecodePeerCommand(d.Body)
		if e != nil {
			writeError(w, e)
			return
		}
		if remote {
			switch b.Action {
			case peering.CompletionReady, peering.CancelPayload, peering.CancelReport, peering.CertificateIssue, peering.PairConnect, peering.BindingRenewInspect, peering.BindingRenewPrepare, peering.BindingRenewCommit, peering.PolicyReserve, peering.PolicyInstall, peering.PolicyFence, peering.PolicyRelease, peering.AuditDeliveryList, peering.AuditDeliveryRead, peering.CompleteRecovery, peering.CancelReconcile, peering.PrepareCancellations, peering.RecoveryRisks, peering.RefreshInspect, peering.RefreshWallet, peering.RecoveryUnlock, peering.MPCWalletUnlock, peering.TaskEvents, peering.TaskReceipt, peering.TaskInspect, peering.TaskRenew, peering.KeygenReauthorize:
			default:
				writeError(w, core.ErrAuthorizationDenied)
				return
			}
		}
		p, e := id.DecodeSignedOwnerCommand(d.Proof)
		if e != nil {
			writeError(w, e)
			return
		}
		if refresh {
			v, ok := s.(interface {
				SubmitRefresh(context.Context, peering.OwnerRequest, []byte) (peering.Result, error)
			})
			if !ok || b.Action != peering.RefreshWallet || string(b.WalletID) != walletID {
				writeError(w, core.ErrScopeMismatch)
				return
			}
			out, e := v.SubmitRefresh(r.Context(), peering.OwnerRequest{Body: b, Proof: p}, d.Box)
			if e != nil {
				writeError(w, e)
				return
			}
			writeJSON(w, 200, out)
			return
		}
		if len(d.Box) != 0 {
			writeError(w, core.ErrInvalidArgument)
			return
		}
		class := op.Pairing
		if strings.HasPrefix(string(b.Action), "mpc.recovery.") || b.Action == peering.RefreshInspect {
			class = op.Recovery
		}
		release, e := op.Enter(r.Context(), class, "")
		if e != nil {
			writeError(w, e)
			return
		}
		defer release()
		out, e := s.PeerControl(r.Context(), peering.OwnerRequest{Body: b, Proof: p})
		if e != nil {
			writeError(w, e)
			return
		}
		writeJSON(w, 200, out)
	})
}
