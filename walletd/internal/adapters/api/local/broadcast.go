//go:build linux || darwin

package local

import (
	"context"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	ports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/evm"
	protocol "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
	"net/http"
	"strings"
)

type AgentBroadcastReporter interface {
	ReportBroadcast(context.Context, evm.BroadcastRequest) (evm.BroadcastReceipt, error)
}

func NewBroadcastRoutes(base Routes, s AgentBroadcastReporter, c ports.BroadcastReportCodec, id protocol.CanonicalCodec) (Routes, error) {
	if base.Agent == nil || s == nil || c == nil || id == nil {
		return Routes{}, core.ErrInvalidArgument
	}
	next := base.Agent
	base.Agent = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/v1/transactions/") || !strings.HasSuffix(r.URL.Path, ":report-broadcast") {
			next.ServeHTTP(w, r)
			return
		}
		if r.Method != "POST" {
			writeError(w, core.ErrNotFound)
			return
		}
		request := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/transactions/"), ":report-broadcast")
		if !core.ValidToken(request, 128) {
			writeError(w, core.ErrInvalidArgument)
			return
		}
		d, e := DecodeJSON[signedBodyDTO](w, r, 16384)
		if e != nil {
			writeError(w, e)
			return
		}
		b, e := c.DecodeBroadcastReport(d.Body)
		if e != nil {
			writeError(w, e)
			return
		}
		if b.Ref.RequestID != request {
			writeError(w, core.ErrScopeMismatch)
			return
		}
		p, e := id.DecodeSignedAgentRequest(d.Proof)
		if e != nil {
			writeError(w, e)
			return
		}
		out, e := s.ReportBroadcast(r.Context(), evm.BroadcastRequest{Body: b, Proof: p})
		if e != nil {
			writeError(w, e)
			return
		}
		writeJSON(w, 200, out)
	})
	return base, nil
}
