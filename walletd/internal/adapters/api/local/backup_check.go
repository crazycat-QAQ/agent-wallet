//go:build linux || darwin

package local

import (
	"context"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/management"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
	"net/http"
	"strings"
)

func RemoteBackupChecks(next http.Handler, s interface {
	BackupCheck(context.Context, m.Request, []byte) (any, error)
}, codec protocol.ManagementCodec, id protocol.CanonicalCodec) http.Handler {
	actions := map[string]identity.APIAction{"endpoint-check": "wallet.endpoint-check", "recovery-progress": "wallet.recovery-progress", "list-backups": m.BackupList, "verify-stored-backup": m.VerifyStored, "mpc-verify-backup": m.MPCVerify, "backup-health": m.HDHealth, "mpc-backup-health": m.MPCHealth}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		part, ok := strings.CutPrefix(r.URL.Path, "/v1/admin/wallets/")
		wallet, suffix, _ := strings.Cut(part, ":")
		action := actions[suffix]
		if !ok || action == "" || r.Method != http.MethodPost {
			next.ServeHTTP(w, r)
			return
		}
		var q sealedWriteDTO
		var e error
		if action == m.HDHealth || action == m.MPCHealth || action == m.BackupList || action == "wallet.recovery-progress" || action == "wallet.endpoint-check" {
			read, err := DecodeJSON[struct {
				Body  []byte `json:"body"`
				Proof []byte `json:"proof"`
			}](w, r, 32768)
			e = err
			q.Body, q.Proof = read.Body, read.Proof
		} else {
			q, e = DecodeJSON[sealedWriteDTO](w, r, 32768)
		}
		if e != nil {
			writeError(w, e)
			return
		}
		body, e := codec.DecodeManagement(q.Body)
		if e != nil || body.Action != action || body.Wallet != core.WalletID(wallet) {
			writeError(w, core.ErrScopeMismatch)
			return
		}
		proof, e := id.DecodeSignedOwnerCommand(q.Proof)
		if e != nil {
			writeError(w, e)
			return
		}
		out, e := s.BackupCheck(r.Context(), m.Request{Body: body, Proof: proof}, q.Box)
		if e != nil {
			writeError(w, e)
			return
		}
		writeJSON(w, 200, out)
	})
}
