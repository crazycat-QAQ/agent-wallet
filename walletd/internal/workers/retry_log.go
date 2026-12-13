package workers

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	op "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/operations"
)

type retryGroup struct {
	reason  string
	count   uint64
	updated time.Time
}

type retryLog struct {
	logger *slog.Logger
	mu     sync.Mutex
	groups map[string]retryGroup
}

func newRetryLog(logger *slog.Logger, instance core.InstanceID, worker string) *retryLog {
	if logger == nil {
		return nil
	}
	return &retryLog{logger: logger.With("instance", instance, "worker", worker), groups: make(map[string]retryGroup)}
}

func retryReason(err error) string {
	var code core.ErrorCode
	var secret core.SecretErrorCode
	var rpc evm.ReadError
	var block core.WalletBlock
	switch {
	case errors.As(err, &code) && code.Valid():
		return code.Error()
	case errors.As(err, &secret) && secret.Valid():
		return secret.Error()
	case errors.As(err, &rpc):
		return rpc.Error()
	case errors.As(err, &block):
		switch block {
		case core.BothWalletsLocked, core.LocalWalletLocked, core.PolicyWalletLocked, core.LocalLeaseUnknown, core.PolicyLeaseUnknown:
			return block.Error()
		}
	case errors.Is(err, context.DeadlineExceeded):
		return "DEADLINE_EXCEEDED"
	case errors.Is(err, context.Canceled):
		return "CANCELLED"
	}
	return "WORK_UNVERIFIED"
}

// The empty job identifies the worker scan. Only allow-listed reasons and a
// request trace leave this process. The persisted eligibility time drives retry.
func (l *retryLog) record(ctx context.Context, job string, err error, next time.Time) {
	if l == nil {
		return
	}
	l.mu.Lock()
	group, exists := l.groups[job]
	if err == nil {
		delete(l.groups, job)
	} else {
		reason := retryReason(err)
		if reason != group.reason {
			group = retryGroup{reason: reason}
		}
		group.count++
		group.updated = time.Now()
		if !exists && len(l.groups) >= 1024 {
			var oldest string
			var oldestAt time.Time
			for id, item := range l.groups {
				if oldestAt.IsZero() || item.updated.Before(oldestAt) {
					oldest, oldestAt = id, item.updated
				}
			}
			delete(l.groups, oldest)
		}
		l.groups[job] = group
	}
	l.mu.Unlock()
	if err == nil && !exists {
		return
	}
	attrs := []any{"reason", group.reason, "consecutive_count", group.count}
	if job != "" {
		attrs = append(attrs, "stage", "job", "trace", op.RequestTraceID(job))
	} else {
		attrs = append(attrs, "stage", "scan")
	}
	if err == nil {
		l.logger.InfoContext(ctx, "worker retry cleared", attrs...)
		return
	}
	attrs = append(attrs, "next_retry_at", next.UTC())
	level := slog.LevelWarn
	if group.count&(group.count-1) != 0 {
		level = slog.LevelDebug
	}
	l.logger.Log(ctx, level, "worker retry pending", attrs...)
}
