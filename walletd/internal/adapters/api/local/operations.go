//go:build linux || darwin

package local

import (
	"context"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"net/http"
	"time"
)

type Operations struct {
	Metrics        func() string
	Peer           func(context.Context) bool
	Ready, Storage func(context.Context) bool
	Version        string
}

func operationRoutes(next http.Handler, ops *Operations, admin bool, identity StatusSource) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		if path != "/live" && (!admin || ops == nil || path != "/ready" && path != "/operations/storage-health" && path != "/operations/key-protector-health" && (path != "/metrics" || ops.Metrics == nil) && path != "/version" && (path != "/operations/peer-health" || ops.Peer == nil)) {
			next.ServeHTTP(w, r)
			return
		}
		if r.Method != "GET" || r.URL.ForceQuery || r.URL.RawQuery != "" || r.URL.RawPath != "" || r.ContentLength != 0 || len(r.TransferEncoding) != 0 || r.Header.Get("Origin") != "" {
			writeError(w, core.ErrInvalidArgument)
			return
		}
		if path == "/live" {
			writeJSON(w, 200, map[string]bool{"live": true})
			return
		}
		if path == "/metrics" {
			w.Header().Set("Content-Type", "text/plain; version=0.0.4")
			_, _ = w.Write([]byte(ops.Metrics()))
			return
		}
		if path == "/version" {
			writeJSON(w, 200, map[string]string{"version": ops.Version})
			return
		}
		ctx, stop := context.WithTimeout(r.Context(), 2*time.Second)
		defer stop()
		var ok bool
		switch path {
		case "/operations/peer-health":
			ok = ops.Peer(ctx)
		case "/ready":
			ok = ops.Ready(ctx)
		case "/operations/storage-health":
			ok = ops.Storage(ctx)
		default:
			v, e := identity(ctx)
			ok = e == nil && v
		}
		status := 503
		if ok {
			status = 200
		}
		writeJSON(w, status, map[string]bool{"ready": ok})
	})
}
