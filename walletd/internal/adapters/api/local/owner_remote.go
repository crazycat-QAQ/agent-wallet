//go:build linux || darwin

package local

import (
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
	"net/http"
	"strings"
	"time"
)

// Build an explicit task-only surface. The generic local Admin mux also has
// bootstrap, unlock and credential operations and must never be mounted here.
func NewRemoteOwnerRoutes(s interface {
	PairingActions
	PeerControls
}, c interface {
	protocol.PairingControlCodec
	protocol.PairingCodec
}, peers protocol.PeeringCodec, id protocol.CanonicalCodec, bodies protocol.ManagementCodec, policies protocol.PolicyManifestCodec, localNode bool) (http.Handler, error) {
	if c == nil || s == nil || peers == nil || id == nil {
		return nil, core.ErrInvalidArgument
	}
	denied := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { writeError(w, core.ErrNotFound) })
	tasks := newPairingHandler(denied, s, c, c, id, !localNode)
	h := peerAdminHandler(tasks, s, peers, id, true)
	if bindings, ok := s.(HandoffActions); ok {
		h = BindingOwnerRoutes(h, bindings, id)
	}
	if local, ok := s.(ManagementActions); ok {
		manage := &managementHTTP{admin: true, service: local, body: bodies, identity: id, policies: policies}
		next := h
		h = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			path := r.URL.Path
			if r.Method == "POST" && strings.HasPrefix(path, "/v1/admin/wallets/") && (strings.HasSuffix(path, ":prepare-activation") || strings.HasSuffix(path, ":activate")) || r.Method == "PUT" && strings.HasPrefix(path, "/v1/admin/policies/") {
				manage.ServeHTTP(w, r)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
	if remote, ok := s.(remoteManagementActions); ok {
		h = sealedManagementRoutes(h, remote, id, bodies)
	}
	return withRoutes(denied, h, 30*time.Second), nil
}
