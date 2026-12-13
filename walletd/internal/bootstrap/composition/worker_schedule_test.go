package composition

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/bootstrap/config"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/workers"
)

// Only the lease repository is substituted. The registry uses its real
// timer, job slots, per-wallet exclusion and Quota's page cursor.
type scheduleTestStore struct {
	storage.TxPorts
	storage.WorkRepository
}

func (s scheduleTestStore) WithinTransaction(_ context.Context, f func(storage.TxPorts) error) error {
	return f(s)
}
func (s scheduleTestStore) Context() context.Context     { return context.Background() }
func (s scheduleTestStore) Work() storage.WorkRepository { return s }
func (scheduleTestStore) Acquire(_ context.Context, q storage.WorkClaim, _, _ time.Time) (storage.WorkClaim, bool, error) {
	return q, true, nil
}
func (scheduleTestStore) Finish(context.Context, storage.WorkClaim, time.Time, time.Time) error {
	return nil
}

func TestConfiguredWorkerSchedule(t *testing.T) {
	for _, tc := range []struct {
		role, extra            string
		parallel, period, page int
	}{
		{"local", "", 4, 10, 32}, {"policy", "", 2, 10, 32},
		{"local", `,"worker_schedule_v1":{"parallelism":2,"tasks":{"local-finality":{"poll_interval_seconds":4,"scan_page_size":2}}}`, 2, 4, 2},
		{"policy", `,"worker_schedule_v1":{"parallelism":3,"tasks":{"policy-finality":{"poll_interval_seconds":3,"scan_page_size":2}}}`, 3, 3, 2},
	} {
		t.Run(fmt.Sprintf("%s-%d", tc.role, tc.period), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				cfg, err := config.DecodeConfig(strings.NewReader(fmt.Sprintf(`{"node_role":%q,"instance_id":"node","data_directory":"/wallet"%s}`, tc.role, tc.extra)))
				if err != nil {
					t.Fatal(err)
				}
				var refs []job.JobRef
				for i := 1; i <= 7; i++ {
					refs = append(refs, job.JobRef{RequestID: fmt.Sprintf("R%d", i), Wallet: core.WalletRef{InstanceID: "node", WalletID: core.WalletID(fmt.Sprintf("W%d", i))}})
				}
				scans := make(chan string, len(refs)+1)
				pending := func(_ context.Context, after string, limit int) ([]job.JobRef, error) {
					if limit != tc.page {
						t.Errorf("scan size %d, want %d", limit, tc.page)
					}
					scans <- after
					var rows []job.JobRef
					for _, ref := range refs {
						if ref.RequestID > after {
							rows = append(rows, ref)
							if len(rows) == limit {
								break
							}
						}
					}
					return rows, nil
				}
				entered := make(chan string, len(refs))
				release := make(chan struct{})
				run := func(ctx context.Context, ref job.JobRef) error {
					entered <- ref.RequestID
					select {
					case <-release:
						return nil
					case <-ctx.Done():
						return ctx.Err()
					}
				}
				w := workers.Quota(tc.role+"-finality", pending, run)
				registry, err := startNodeWorkers(context.Background(), scheduleTestStore{}, cfg, []workers.Worker{w})
				if err != nil {
					t.Fatal(err)
				}
				defer registry.Close()
				synctest.Wait()
				time.Sleep(time.Duration(tc.period)*time.Second - time.Millisecond)
				synctest.Wait()
				if len(scans) != 0 {
					t.Fatal("polled early")
				}
				time.Sleep(time.Millisecond)
				synctest.Wait()
				if len(entered) != tc.parallel {
					t.Errorf("concurrent jobs %d, want %d", len(entered), tc.parallel)
				}
				close(release)
				synctest.Wait()
				want := []string{""}
				if tc.page == 2 {
					want = []string{"", "R2", "R4", "R6"}
				}
				var cursors []string
				for len(scans) > 0 {
					cursors = append(cursors, <-scans)
				}
				if !slices.Equal(cursors, want) {
					t.Fatalf("cursors %v, want %v", cursors, want)
				}
				var got []string
				for len(entered) > 0 {
					got = append(got, <-entered)
				}
				slices.Sort(got)
				if !slices.Equal(got, []string{"R1", "R2", "R3", "R4", "R5", "R6", "R7"}) {
					t.Fatal("skipped or repeated jobs", got)
				}
			})
		})
	}
}

func TestWorkerOverrideMustMatchRegisteredTask(t *testing.T) {
	cfg := config.Config{InstanceID: "B", NodeRole: core.RolePolicy, WorkerSchedule: config.WorkerSchedule{Tasks: map[string]config.TaskSchedule{"sign-results": {PageSize: 1}}}}
	if _, err := startNodeWorkers(context.Background(), scheduleTestStore{}, cfg, nil); !errors.Is(err, config.ErrInvalidConfig) {
		t.Fatal(err)
	}
}
