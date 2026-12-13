//go:build linux || darwin

package local

import (
	op "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/operations"
	"net/http"
	"strings"
)

func RequestAdmission(next http.Handler, a op.Admission, admin bool) http.Handler {
	if a == nil || next == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := op.With(r.Context(), a)
		done, err := op.BeginWork(ctx)
		if err != nil {
			writeError(w, err)
			return
		}
		defer done()
		class := requestResource(r.URL.Path, admin)
		release, e := op.Enter(ctx, class, "")
		if e != nil {
			w.Header().Set("Retry-After", "1")
			writeError(w, e)
			return
		}
		defer release()
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func requestResource(path string, admin bool) op.Resource {
	if !admin {
		return op.Agent
	}
	switch {
	case strings.HasPrefix(path, "/peer/v1/tasks/"), strings.HasPrefix(path, "/peer/v1/mpc/sessions/"):
		return op.MPC
	case strings.HasPrefix(path, "/peer/"), path == "/v1/admin/pairings:prepare", path == "/v1/admin/instances:pair", strings.HasPrefix(path, "/v1/admin/pairings/"):
		return op.Pairing
	case strings.HasPrefix(path, "/v1/admin/recovery/"), path == "/v1/admin/tasks:export-backup":
		return op.Recovery
	}
	if wallet, ok := strings.CutPrefix(path, "/v1/admin/wallets/"); ok {
		_, verb, _ := strings.Cut(wallet, ":")
		switch verb {
		case "recovery-progress", "refresh", "backup", "restore", "verify-backup", "list-backups", "restore-status", "mpc-restore-status", "backup-health", "mpc-backup-health", "mpc-verify-backup", "verify-stored-backup", "mpc-backup", "mpc-restore":
			return op.Recovery
		}
	}
	return op.Ingress
}
