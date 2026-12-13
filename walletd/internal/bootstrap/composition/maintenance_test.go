//go:build linux || darwin

package composition

import (
	"context"
	"errors"
	appops "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/operations"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	op "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/operations"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/workers"
	"testing"
	"time"
)

func awaitMaintenance(t *testing.T, h *pairingHTTP, name string, check func(storage.TxPorts) (bool, error)) {
	t.Helper()
	ctx := storage.PeerAdmission(context.Background())
	specs := maintenanceWorkers(h.s, h.f.keys, h.f.cfg, h.provider.(taskHost).TaskParticipant().ReconcileRecovery)
	for _, w := range specs {
		if w.Name != name {
			continue
		}
		// Require an actual finished worker invocation, even if the status was
		// already present before startup.
		original := w.Scan
		completed := make(chan error, 32)
		w.Scan = func(c context.Context, after string, pageSize int) ([]workers.Job, string, error) {
			jobs, next, e := original(c, after, pageSize)
			for i, j := range jobs {
				jobs[i].Run = func(c context.Context) error {
					err := j.Run(c)
					select {
					case completed <- err:
					case <-c.Done():
					}
					return err
				}
			}
			return jobs, next, e
		}
		w.Immediate = true
		w.Interval = 200 * time.Millisecond
		gate := appops.NewLimits(time.Now)
		registry, e := workers.Start(op.With(ctx, gate), h.s, h.f.cfg.InstanceID, 1, w)
		if e != nil {
			t.Fatal(e)
		}
		defer registry.Close()
		deadline := time.After(12 * time.Second)
		for {
			select {
			case e := <-completed:
				if e != nil && !(name == "critical-journal" && errors.Is(e, core.ErrPolicyStateRecoveryBlocked)) {
					t.Fatal(name, e)
				}
				var ok bool
				e = h.s.WithinTransaction(ctx, func(tx storage.TxPorts) error { var x error; ok, x = check(tx); return x })
				if e != nil && !errors.Is(e, core.ErrNotFound) {
					t.Fatal(name, e)
				}
				if ok {
					// Run has reported its result. Let the scheduler finish its
					// durable claim before Close cancels the worker context.
					select {
					case <-gate.StopNew():
						return
					case <-deadline:
						t.Fatal("worker did not finish its claim", name)
					}
				}
			case <-deadline:
				t.Fatal("worker did not converge", name)
			}
		}
	}
	t.Fatal("unregistered worker", name)
}
