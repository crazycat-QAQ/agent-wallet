package operations

import (
	"context"
	"fmt"
	op "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/operations"
	"log/slog"
	"strings"
	"sync/atomic"
)

var resourceNames = [op.Resources]string{"agent", "auth", "wallet", "mpc", "pairing", "recovery", "rpc", "key", "outbox", "ingress"}
var stageNames = [op.Stages]string{"confirm", "peer_reserve", "final_gate", "delivery", "authentication", "rpc_read"}
var outcomeNames = [op.Outcomes]string{"started", "ok", "failed", "limited"}

// Structurally redact: the writer never receives wire bodies, URLs, errors,
// wallet/agent identities, or arbitrary user-supplied attribute names.
type telemetry struct {
	logger  *slog.Logger
	stages  [op.Stages][op.Outcomes]atomic.Uint64
	limited [op.Resources]atomic.Uint64
}

func (l *Limits) Record(s op.Stage, o op.Outcome, request string) {
	if s >= op.Stages || o >= op.Outcomes {
		return
	}
	l.stages[s][o].Add(1)
	if l.logger == nil || request == "" {
		return
	}
	trace := op.RequestTraceID(request)
	l.logger.Info("wallet operation", "stage", stageNames[s], "outcome", outcomeNames[o], "trace", trace)
}
func (l *Limits) Metrics() string {
	var out strings.Builder
	for r, name := range resourceNames {
		fmt.Fprintf(&out, "walletd_resource_limited_total{resource=%q} %d\n", name, l.limited[r].Load())
	}
	for s, stage := range stageNames {
		for o, result := range outcomeNames {
			fmt.Fprintf(&out, "walletd_operations_total{stage=%q,outcome=%q} %d\n", stage, result, l.stages[s][o].Load())
		}
	}
	return out.String()
}

var signingPoints = [op.SignPoints]string{"reserve", "receipt_committed", "receipt_received", "receipt_mirrored", "opening", "opened", "round_completed", "gate_entered", "gate_committed", "protocol", "frame_read", "frame_write", "frame_ping"}

func (l *Limits) RecordSign(e op.SignObservation) {
	if l.logger == nil || !e.Valid() {
		return
	}
	level := slog.LevelInfo
	if e.FirstError != "" {
		level = slog.LevelWarn
	} else if e.Point == op.RoundCompleted || e.Point == op.FrameRead || e.Point == op.FrameWrite || e.Point == op.FramePing {
		level = slog.LevelDebug
	}
	l.logger.Log(context.Background(), level, "MPC signing evidence", "elapsed_ms", e.ElapsedMS, "trace", e.Trace, "session_trace", e.Session, "role", e.Role, "point", signingPoints[e.Point], "last_round", e.LastRound, "remaining_ms", e.RemainingMS, "first_error", e.FirstError)
}
