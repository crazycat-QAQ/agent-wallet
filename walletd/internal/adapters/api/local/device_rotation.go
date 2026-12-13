//go:build linux || darwin

package local

import (
	"context"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
	"net/http"
)

type DeviceRotations interface {
	RotateOwnDevice(context.Context, identity.DeviceRotationRequest) (identity.CredentialRotationResult, error)
}
type deviceRotationDTO struct {
	Body     identity.DeviceRotationBody `json:"body"`
	Proof    []byte                      `json:"proof"`
	Password []byte                      `json:"password"`
}

func NewDeviceRotationAdminRoutes(next http.Handler, s DeviceRotations, id protocol.CanonicalCodec) (http.Handler, error) {
	if next == nil || s == nil || id == nil {
		return nil, core.ErrInvalidArgument
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/admin/instance:rotate-device" {
			next.ServeHTTP(w, r)
			return
		}
		if r.Method != "POST" {
			writeError(w, core.ErrNotFound)
			return
		}
		d, e := DecodeJSON[deviceRotationDTO](w, r, 16384)
		if e != nil {
			writeError(w, e)
			return
		}
		defer clear(d.Password)
		if len(d.Password) == 0 || len(d.Password) > 1024 {
			writeError(w, core.ErrInvalidArgument)
			return
		}
		p, e := id.DecodeSignedOwnerCommand(d.Proof)
		if e != nil {
			writeError(w, e)
			return
		}
		pwd, e := secret.NewSecretBytes(d.Password)
		if e != nil {
			writeError(w, e)
			return
		}
		defer func() { pwd.Destroy(); <-pwd.Cleared() }()
		out, e := s.RotateOwnDevice(r.Context(), identity.DeviceRotationRequest{Body: d.Body, Authorization: p, Password: pwd})
		if e != nil {
			writeError(w, e)
			return
		}
		writeJSON(w, 200, out)
	}), nil
}
