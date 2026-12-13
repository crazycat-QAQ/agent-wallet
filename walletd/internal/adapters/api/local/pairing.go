//go:build linux || darwin

package local

import (
	"context"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	wm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
	"net/http"
	"strings"
)

type taskDeliveryDTO struct {
	Body        []byte `json:"body"`
	Proof       []byte `json:"proof"`
	SealedInput []byte `json:"sealed_input,omitempty"`
	ExportProof []byte `json:"export_proof,omitempty"`
}
type taskProtectionActions interface {
	ReceiveTaskInput(context.Context, model.SignedTask, []byte) (model.TaskRecord, error)
	ExportTaskBackup(context.Context, model.SignedTask, identity.SignedOwnerCommand, []byte) (wm.ConfigBackup, error)
}
type PairingActions interface {
	SubmitOwnerTask(context.Context, model.SignedTask) (model.TaskRecord, error)
	PreparePairing(context.Context, model.DraftRequest) (model.View, error)
	ReadPairing(context.Context, model.ReadRequest) (model.View, error)
	AuthorizePairing(context.Context, model.AuthorizationRequest) (model.Outcome, error)
}

func NewPairingAdminRoutes(next http.Handler, s PairingActions, c protocol.PairingCodec, control protocol.PairingControlCodec, id protocol.CanonicalCodec) (http.Handler, error) {
	if next == nil || s == nil || c == nil || control == nil || id == nil {
		return nil, core.ErrInvalidArgument
	}
	return newPairingHandler(next, s, c, control, id, true), nil
}
func newPairingHandler(next http.Handler, s PairingActions, c protocol.PairingCodec, control protocol.PairingControlCodec, id protocol.CanonicalCodec, allowDraft bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		export := r.URL.Path == "/v1/admin/tasks:export-backup"
		if r.URL.Path == "/v1/admin/tasks:submit" || export {
			if r.Method != "POST" {
				writeError(w, core.ErrNotFound)
				return
			}
			d, e := DecodeJSON[taskDeliveryDTO](w, r, 32768)

			if e != nil {
				writeError(w, e)
				return
			}
			task, e := c.DecodeOwnerTask(d.Body)
			if e != nil {
				writeError(w, e)
				return
			}
			proof, e := id.DecodeSignedOwnerCommand(d.Proof)
			if e != nil {
				writeError(w, e)
				return
			}
			q := model.SignedTask{Task: task, Proof: proof}
			provider, ok := s.(taskProtectionActions)
			if export {
				if !ok || len(d.SealedInput) == 0 {
					writeError(w, core.ErrInvalidArgument)
					return
				}
				auth, e := id.DecodeSignedOwnerCommand(d.ExportProof)
				if e != nil {
					writeError(w, e)
					return
				}
				packet, e := provider.ExportTaskBackup(r.Context(), q, auth, d.SealedInput)
				if e != nil {
					writeError(w, e)
					return
				}
				writeJSON(w, 200, struct {
					Package []byte `json:"package"`
				}{packet.Bytes()})
				return
			}
			if len(d.ExportProof) != 0 {
				writeError(w, core.ErrInvalidArgument)
				return
			}
			var row model.TaskRecord
			if len(d.SealedInput) > 0 {
				if !ok {
					writeError(w, core.ErrAuthorizationUnavailable)
					return
				}
				row, e = provider.ReceiveTaskInput(r.Context(), q, d.SealedInput)
			} else {
				row, e = s.SubmitOwnerTask(r.Context(), q)
			}
			if e != nil {
				writeError(w, e)
				return
			}
			writeJSON(w, 200, struct {
				TaskID core.OperationID `json:"task_id"`
				Phase  model.TaskPhase  `json:"phase"`
			}{row.Task.ID, row.Phase})
			return
		}
		prepare := r.URL.Path == "/v1/admin/pairings:prepare" && allowDraft
		authorize := r.URL.Path == "/v1/admin/instances:pair"
		read := strings.HasPrefix(r.URL.Path, "/v1/admin/pairings/")
		if !prepare && !authorize && !read {
			next.ServeHTTP(w, r)
			return
		}
		if read {
			if r.Method != "GET" {
				writeError(w, core.ErrNotFound)
				return
			}
			pid := strings.TrimPrefix(r.URL.Path, "/v1/admin/pairings/")
			raw, proof, e := publicReadHeaders(r)
			if e != nil {
				writeError(w, e)
				return
			}
			b, e := control.DecodePairingRead(raw)
			if e != nil {
				writeError(w, e)
				return
			}
			if b.PairingID != pid {
				writeError(w, core.ErrScopeMismatch)
				return
			}
			p, e := id.DecodeSignedOwnerCommand(proof)
			if e != nil {
				writeError(w, e)
				return
			}
			out, e := s.ReadPairing(r.Context(), model.ReadRequest{Body: b, Proof: p})
			if e != nil {
				writeError(w, e)
				return
			}
			writeJSON(w, 200, out)
			return
		}
		if r.Method != "POST" {
			writeError(w, core.ErrNotFound)
			return
		}
		d, e := DecodeJSON[signedBodyDTO](w, r, 32768)
		if e != nil {
			writeError(w, e)
			return
		}
		proof, e := id.DecodeSignedOwnerCommand(d.Proof)
		if e != nil {
			writeError(w, e)
			return
		}
		if prepare {
			b, e := control.DecodePairingDraft(d.Body)
			if e != nil {
				writeError(w, e)
				return
			}
			out, e := s.PreparePairing(r.Context(), model.DraftRequest{Body: b, Proof: proof})
			if e != nil {
				writeError(w, e)
				return
			}
			writeJSON(w, 200, out)
			return
		}
		b, e := c.DecodePairingAuthorization(d.Body)
		if e != nil {
			writeError(w, e)
			return
		}
		out, e := s.AuthorizePairing(r.Context(), model.AuthorizationRequest{Body: b, Proof: proof})
		if e != nil {
			writeError(w, e)
			return
		}
		status := 200
		if out.Rejection != model.NoRejection {
			status = 409
		}
		writeJSON(w, status, out)
	})
}
