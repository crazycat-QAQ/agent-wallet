//go:build linux || darwin

package local

import (
	"context"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/management"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
	"net/http"
	"strings"
)

type RecoveryActions interface {
	Run(context.Context, m.Request, m.Input) (m.Result, error)
}

func RecoveryRoutes(next http.Handler, s RecoveryActions, codec protocol.ManagementCodec, id protocol.CanonicalCodec) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path, ok := strings.CutPrefix(r.URL.Path, "/v1/admin/wallets/")
		wallet, verb, found := strings.Cut(path, ":")
		actions := map[string]string{"readiness": "wallet.readiness", "list-backups": string(m.BackupList), "restore-status": string(m.CandidateStatus), "mpc-restore-status": string(m.MPCCandidateStatus), "backup-health": string(m.HDHealth), "mpc-backup-health": string(m.MPCHealth), "mpc-verify-backup": string(m.MPCVerify), "verify-stored-backup": string(m.VerifyStored), "mpc-backup": string(m.MPCBackup), "mpc-restore": string(m.MPCRestore)}
		action := actions[verb]
		if !ok || !found || action == "" {
			next.ServeHTTP(w, r)
			return
		}
		if r.Method != "POST" {
			writeError(w, core.ErrNotFound)
			return
		}
		d, e := DecodeJSON[ownerDTO](w, r, 65536)
		if e != nil {
			writeError(w, e)
			return
		}
		defer d.clear()
		b, e := codec.DecodeManagement(d.Body)
		if e != nil || string(b.Wallet) != wallet || string(b.Action) != action {
			writeError(w, core.ErrScopeMismatch)
			return
		}
		p, e := id.DecodeSignedOwnerCommand(d.Proof)
		if e != nil {
			writeError(w, e)
			return
		}
		in, e := d.input()
		if e != nil {
			writeError(w, e)
			return
		}
		defer in.Destroy()
		out, e := s.Run(r.Context(), m.Request{Body: b, Proof: p}, in)
		if e != nil {
			writeError(w, e)
			return
		}
		writeJSON(w, 200, out)
	})
}
