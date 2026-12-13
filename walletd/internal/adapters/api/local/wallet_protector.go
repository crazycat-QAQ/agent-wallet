//go:build linux || darwin

package local

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/management"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
)

type ProtectorActions interface {
	ownerRotationActions
	OwnerPolicyHead(context.Context, m.Request) (map[string]any, error)
	CommandProgress(context.Context, m.Request) (map[string]any, error)
	ChangeProtector(context.Context, m.Request, []byte) (m.OperationReceipt, error)
	ProtectorStatus(context.Context, m.Request) (map[string]any, error)
	ProtectorLookup(context.Context, []byte, identity.SignedOwnerCommand) (m.OperationReceipt, error)
}

type operationReader interface {
	RemoteLookup(context.Context, []byte, identity.SignedOwnerCommand) (m.OperationReceipt, error)
}

func ProtectorRoutes(next http.Handler, actions ProtectorActions, role core.NodeRole, codec protocol.ManagementCodec, id protocol.CanonicalCodec, existing operationReader) http.Handler {
	return withRoutes(next, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		if r.Method == http.MethodPost && (path == "/v1/admin/owner:rotate" || path == "/v1/admin/owner:resolve-rotation") {
			ownerRotationRoute(w, r, actions, id, path == "/v1/admin/owner:resolve-rotation")
			return
		}
		progress := path == "/v1/admin/owner:command-progress"
		lookup := path == "/v1/admin/operations:read"
		part, ok := strings.CutPrefix(path, "/v1/admin/wallets/")
		wallet, suffix, split := strings.Cut(part, ":")
		if r.Method != http.MethodPost || !lookup && !progress && (!ok || !split || suffix != "lease-receipt" && suffix != "usage" && suffix != "usage-detail" && suffix != "policy-head" && suffix != "change-protector" && suffix != "protector-status") {
			next.ServeHTTP(w, r)
			return
		}
		var raw, proof, box []byte
		if suffix == "change-protector" {
			dto, e := DecodeJSON[sealedWriteDTO](w, r, 32768)
			if e != nil {
				writeError(w, e)
				return
			}
			raw, proof, box = dto.Body, dto.Proof, dto.Box
		} else {
			dto, e := DecodeJSON[struct {
				Body  []byte `json:"body"`
				Proof []byte `json:"proof"`
			}](w, r, 32768)
			if e != nil {
				writeError(w, e)
				return
			}
			raw, proof = dto.Body, dto.Proof
		}
		p, e := id.DecodeSignedOwnerCommand(proof)
		if e != nil {
			writeError(w, e)
			return
		}
		var out any
		if progress {
			b, err := codec.DecodeManagement(raw)
			if err != nil || b.Action != "owner.command-progress" {
				writeError(w, core.ErrScopeMismatch)
				return
			}
			out, e = actions.CommandProgress(r.Context(), m.Request{Body: b, Proof: p})
		} else if lookup {
			if _, _, _, _, err := codec.DecodeProtectorLookup(raw, role); err != nil && existing != nil {
				out, e = existing.RemoteLookup(r.Context(), raw, p)
			} else {
				out, e = actions.ProtectorLookup(r.Context(), raw, p)
			}
		} else {
			b, err := codec.DecodeManagement(raw)
			if err != nil || b.Wallet != core.WalletID(wallet) || string(b.Action) != "wallet."+suffix {
				writeError(w, core.ErrScopeMismatch)
				return
			}
			q := m.Request{Body: b, Proof: p}
			if suffix == "change-protector" {
				out, e = actions.ChangeProtector(r.Context(), q, box)
			} else if suffix == "usage" || suffix == "usage-detail" || suffix == "policy-head" || suffix == "lease-receipt" {
				out, e = actions.OwnerPolicyHead(r.Context(), q)
			} else {
				out, e = actions.ProtectorStatus(r.Context(), q)
			}
		}
		if e != nil {
			writeError(w, e)
			return
		}
		writeJSON(w, http.StatusOK, out)
	}), 30*time.Second)
}
