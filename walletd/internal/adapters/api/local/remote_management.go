//go:build linux || darwin

package local

import (
	"context"
	"net/http"
	"strings"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/management"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
)

type remoteManagementActions interface {
	RemoteSnapshot(context.Context, m.Request) (m.Result, error)
	RemoteWrite(context.Context, m.Request, []byte, []byte) (m.OperationReceipt, error)
	RemoteLookup(context.Context, []byte, identity.SignedOwnerCommand) (m.OperationReceipt, error)
}

type sealedWriteDTO struct {
	Body  []byte `json:"body"`
	Proof []byte `json:"proof"`
	Box   []byte `json:"sealed_input"`
}

func decodeRemoteWrite(w http.ResponseWriter, r *http.Request, verify bool) (sealedWriteDTO, []byte, error) {
	if !verify {
		d, e := DecodeJSON[sealedWriteDTO](w, r, 32768)
		return d, nil, e
	}
	d, e := DecodeJSON[struct {
		Body    []byte `json:"body"`
		Proof   []byte `json:"proof"`
		Box     []byte `json:"sealed_input"`
		Package []byte `json:"package"`
	}](w, r, 65536)
	return sealedWriteDTO{Body: d.Body, Proof: d.Proof, Box: d.Box}, d.Package, e
}
func sealedManagementRoutes(next http.Handler, s remoteManagementActions, id protocol.CanonicalCodec, bodies protocol.ManagementCodec) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		if r.Method != "POST" {
			next.ServeHTTP(w, r)
			return
		}
		var action identity.APIAction
		var wallet core.WalletID
		lookup := path == "/v1/admin/operations:read"
		if path == "/v1/admin/wallets:create" {
			action = identity.ActionWalletCreate
		} else if strings.HasPrefix(path, "/v1/admin/wallets/") {
			part := strings.TrimPrefix(path, "/v1/admin/wallets/")
			split := strings.LastIndexByte(part, ':')
			if split < 1 {
				next.ServeHTTP(w, r)
				return
			}
			wallet = core.WalletID(part[:split])
			switch part[split+1:] {
			case "inspect":
				action = m.AdminRead
			case "backup":
				action = m.Backup
			case "verify-backup":
				action = m.VerifyBackup
			case "unlock":
				action = identity.ActionWalletUnlock
			}
		}
		if action == "" && !lookup {
			next.ServeHTTP(w, r)
			return
		}
		var out m.OperationReceipt
		var e error
		if lookup || action == m.AdminRead {
			d, x := DecodeJSON[struct {
				Body  []byte `json:"body"`
				Proof []byte `json:"proof"`
			}](w, r, 32768)
			if x != nil {
				writeError(w, x)
				return
			}
			proof, x := id.DecodeSignedOwnerCommand(d.Proof)
			if x != nil {
				writeError(w, x)
				return
			}
			if action == m.AdminRead {
				b, e := bodies.DecodeManagement(d.Body)
				if e != nil || b.Action != action || b.Wallet != wallet {
					writeError(w, core.ErrScopeMismatch)
					return
				}
				view, e := s.RemoteSnapshot(r.Context(), m.Request{Body: b, Proof: proof})
				if e != nil {
					writeError(w, e)
					return
				}
				writeJSON(w, 200, view)
				return
			}
			out, e = s.RemoteLookup(r.Context(), d.Body, proof)
		} else {
			d, pkg, x := decodeRemoteWrite(w, r, action == m.VerifyBackup)
			if x != nil {
				writeError(w, x)
				return
			}
			b, x := bodies.DecodeManagement(d.Body)
			if x != nil || b.Action != action || b.Wallet != wallet {
				writeError(w, core.ErrScopeMismatch)
				return
			}
			proof, x := id.DecodeSignedOwnerCommand(d.Proof)
			if x != nil {
				writeError(w, x)
				return
			}
			out, e = s.RemoteWrite(r.Context(), m.Request{Body: b, Proof: proof}, d.Box, pkg)
		}
		if e != nil {
			writeError(w, e)
			return
		}
		status := http.StatusOK
		if !lookup && out.Phase == "ACCEPTED" {
			status = http.StatusAccepted
		}
		writeJSON(w, status, out)
	})
}
