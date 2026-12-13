package composition

import (
	"context"
	"slices"
	"time"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/bootstrap/config"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/workers"
)

// Called after assembling the role's actual workers and before starting any
// goroutines. An override cannot register a new worker or change its job.
func startNodeWorkers(ctx context.Context, db storage.UnitOfWork, cfg config.Config, specs []workers.Worker) (*workers.Registry, error) {
	schedule := cfg.WorkerSchedule
	parallel := schedule.Parallelism
	if parallel == 0 {
		parallel = 4
		if cfg.NodeRole == core.RolePolicy {
			parallel = 2
		}
	}
	specs = slices.Clone(specs)
	matched := 0
	for i := range specs {
		if cfg.Logger != nil {
			specs[i].Logger = cfg.Logger.With("role", cfg.NodeRole)
		}
		override, ok := schedule.Tasks[specs[i].Name]
		if !ok {
			continue
		}
		matched++
		if override.IntervalSeconds < 0 || override.IntervalSeconds > config.MaxPollIntervalSeconds || override.PageSize < 0 || override.PageSize > core.MaxPageSize {
			return nil, config.ErrInvalidConfig
		}
		if override.IntervalSeconds != 0 {
			specs[i].Interval = time.Duration(override.IntervalSeconds) * time.Second
		}
		if override.PageSize != 0 {
			specs[i].PageSize = override.PageSize
		}
	}
	if matched != len(schedule.Tasks) {
		return nil, config.ErrInvalidConfig
	}
	return workers.Start(ctx, db, cfg.InstanceID, parallel, specs...)
}
