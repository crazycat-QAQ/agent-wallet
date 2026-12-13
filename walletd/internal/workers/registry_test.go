package workers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"log/slog"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

type leaseOnly struct {
	storage.TxPorts
	storage.WorkRepository
	nextDelay time.Duration
	nextAt    time.Time
}

func (l *leaseOnly) WithinTransaction(c context.Context, f func(storage.TxPorts) error) error {
	return f(l)
}
func (l *leaseOnly) Context() context.Context     { return context.Background() }
func (l *leaseOnly) Work() storage.WorkRepository { return l }
func (l *leaseOnly) Acquire(_ context.Context, q storage.WorkClaim, _, _ time.Time) (storage.WorkClaim, bool, error) {
	return q, true, nil
}
func (l *leaseOnly) Finish(_ context.Context, _ storage.WorkClaim, now, next time.Time) error {
	if !next.IsZero() {
		l.nextDelay = next.Sub(now)
		l.nextAt = next
	}
	return nil
}

func TestPolicySyncRechecksAfterRejectedRead(t *testing.T) {
	for _, w := range LocalTasks(nil, nil, nil, "A") {
		if w.Name != "policy-sync" {
			continue
		}
		db := &leaseOnly{}
		execute(context.Background(), db, "A", w, Job{"W1", "policy:W1", func(context.Context) error {
			return core.ErrAuthenticationFailed
		}}, nil)
		if db.nextDelay != w.Interval {
			t.Fatalf("next policy poll in %s, want %s", db.nextDelay, w.Interval)
		}
		return
	}
	t.Fatal("policy-sync worker missing")
}
func TestSameWalletJobsBothRunWithoutOverlap(t *testing.T) {
	var active atomic.Int32
	ran := make(chan string, 2)
	run := func(id string) Job {
		return Job{id, "wallet:W1", func(ctx context.Context) error {
			if active.Add(1) != 1 {
				t.Error("overlapping wallet jobs")
			}
			defer active.Add(-1)
			time.Sleep(time.Millisecond)
			ran <- id
			return nil
		}}
	}
	w := Worker{Name: "test", Interval: time.Hour, Timeout: time.Second, Immediate: true, Scan: func(context.Context, string, int) ([]Job, string, error) {
		return []Job{run("nonce9"), run("nonce10")}, "", nil
	}}
	registry, e := Start(context.Background(), &leaseOnly{}, core.InstanceID("A"), 2, w)
	if e != nil {
		t.Fatal(e)
	}
	defer registry.Close()
	seen := map[string]bool{}
	for range 2 {
		select {
		case id := <-ran:
			seen[id] = true
		case <-time.After(2 * time.Second):
			t.Fatal("wallet task starved")
		}
	}
	if len(seen) != 2 {
		t.Fatal("duplicate job", seen)
	}
}

// Run every five-minute tick in a day, including a restart halfway through.
// synctest also waits for all registry/job goroutines to exit the test bubble.
func TestDayOfPollingAcrossShutdown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var runs atomic.Int32
		w := Worker{Name: "original-request", Interval: 5 * time.Minute, Timeout: time.Minute, Immediate: true, Scan: func(context.Context, string, int) ([]Job, string, error) {
			return []Job{{ID: "R9", Resource: "W1", Run: func(context.Context) error { runs.Add(1); return nil }}}, "", nil
		}}
		for range 2 {
			start := runs.Load()
			r, err := Start(context.Background(), &leaseOnly{}, "A", 1, w)
			if err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
			for range 144 {
				time.Sleep(w.Interval)
				synctest.Wait()
			}
			if got := runs.Load() - start; got != 145 {
				t.Fatal("missed or duplicated polls", got)
			}
			r.Close()
			stopped := runs.Load()
			time.Sleep(w.Interval)
			synctest.Wait()
			if runs.Load() != stopped {
				t.Fatal("job survived registry shutdown")
			}
		}
	})
}

func TestWorkerRetryLogUsesScheduledTimeAndGroupsReasons(t *testing.T) {
	var buf bytes.Buffer
	log := newRetryLog(slog.New(slog.NewJSONHandler(&buf, nil)), "A", "mpc-confirmations")
	db := &leaseOnly{}
	w := Worker{Name: "mpc-confirmations", Timeout: time.Second, Interval: time.Second}
	failures := []error{core.ErrWalletLocked, core.ErrWalletLocked, core.ErrWalletLocked, errors.New("private endpoint"), nil}
	var scheduled []time.Time
	for _, err := range failures {
		execute(context.Background(), db, "A", w, Job{"R9", "wallet:W1", func(context.Context) error { return err }}, log)
		scheduled = append(scheduled, db.nextAt)
	}
	type entry struct {
		Reason string
		Count  int       `json:"consecutive_count"`
		Next   time.Time `json:"next_retry_at"`
		Trace  string
		Level  string
	}
	var rows []entry
	dec := json.NewDecoder(&buf)
	for dec.More() {
		var row entry
		if err := dec.Decode(&row); err != nil {
			t.Fatal(err)
		}
		rows = append(rows, row)
	}
	if len(rows) != 4 || rows[0].Reason != "WALLET_LOCKED" || !rows[0].Next.Equal(scheduled[0]) || rows[0].Count != 1 || rows[1].Count != 2 || rows[2].Count != 1 || rows[2].Reason != "WORK_UNVERIFIED" || rows[3].Level != "INFO" {
		t.Fatal(rows)
	}
	for _, row := range rows[:3] {
		if row.Level != "WARN" || row.Next.IsZero() || row.Trace != rows[0].Trace || row.Trace == "" || strings.Contains(row.Reason, "private") {
			t.Fatal(row)
		}
	}
}
