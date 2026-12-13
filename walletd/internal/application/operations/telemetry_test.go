package operations

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	op "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/operations"
	"log/slog"
	"strings"
	"testing"
	"time"
)

func TestTraceDoesNotRenderUntrustedInput(t *testing.T) {
	var output bytes.Buffer
	l := NewLimits(time.Now)
	l.logger = slog.New(slog.NewJSONHandler(&output, nil))
	input := "CANARY-private-password/raw-tx"
	l.Record(op.Confirm, op.Started, input)
	l.Record(op.Stage(255), op.Failed, input)
	if strings.Count(output.String(), "wallet operation") != 1 || strings.Contains(output.String(), input) || strings.Contains(l.Metrics(), input) {
		t.Fatal("log boundary failed")
	}
}

func TestSigningEvidenceFirstErrorRoundAndDeadline(t *testing.T) {
	var output bytes.Buffer
	limits := NewLimits(time.Now)
	limits.logger = slog.New(slog.NewJSONHandler(&output, &slog.HandlerOptions{Level: slog.LevelDebug}))
	c, cancel := context.WithTimeout(op.With(t.Context(), limits), time.Minute)
	defer cancel()
	c = op.WithSigningTrace(c, core.RolePolicy, "private-request")
	op.BindSignSession(c, "private-session", time.Now().Add(10*time.Second))
	op.SignRound(c, 2)
	op.SignRound(c, 2)
	op.SignFailure(c, op.FrameRead, fmt.Errorf("CANARY private payload: %w", context.DeadlineExceeded))
	op.SignFailure(c, op.Protocol, errors.New("CANARY secondary"))
	limits.RecordSign(op.SignObservation{Trace: "CANARY-unsafe", Role: core.RoleLocal, FirstError: "arbitrary text"})
	if strings.Contains(output.String(), "private") || strings.Contains(output.String(), "CANARY") {
		t.Fatal("unredacted evidence")
	}
	lines := strings.Split(strings.TrimSpace(output.String()), "\n")
	if len(lines) != 2 {
		t.Fatal("duplicate round or secondary error", len(lines))
	}
	digest := sha256.Sum256([]byte("walletd/session-trace/v1\x00private-session"))
	wantSession := hex.EncodeToString(digest[:16])
	for i, line := range lines {
		var row struct {
			Point, Trace, Role string
			Session            string `json:"session_trace"`
			Round              uint64 `json:"last_round"`
			Remaining          int64  `json:"remaining_ms"`
			Error              string `json:"first_error"`
		}
		if err := json.Unmarshal([]byte(line), &row); err != nil {
			t.Fatal(err)
		}
		if row.Role != "policy" || row.Round != 2 || row.Remaining < 0 || row.Remaining > 10000 || row.Trace != op.RequestTraceID("private-request") || row.Session != wantSession {
			t.Fatal("scope or budget")
		}
		if i == 0 && (row.Point != "round_completed" || row.Error != "") || i == 1 && (row.Point != "frame_read" || row.Error != "deadline") {
			t.Fatal("incorrect evidence sequence")
		}
	}
}
