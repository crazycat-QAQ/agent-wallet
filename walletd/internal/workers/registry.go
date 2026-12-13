// Package workers schedules durable application work for one running node.
package workers

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	op "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/operations"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"log/slog"
	"math"
	"sync"
	"time"
)

type Job struct {
	ID, Resource string
	Run          func(context.Context) error
}
type Worker struct {
	Logger            *slog.Logger
	PageSize          int
	Name              string
	Interval, Timeout time.Duration
	Immediate         bool
	PollOnError       bool
	Scan              func(context.Context, string, int) (jobs []Job, next string, err error)
}
type Registry struct {
	cancel context.CancelFunc
	done   chan struct{}
}

func (r *Registry) Close() { r.cancel(); <-r.done }
func Start(parent context.Context, db storage.UnitOfWork, instance core.InstanceID, parallel int, specs ...Worker) (*Registry, error) {
	if parent == nil || db == nil || !instance.Valid() || parallel < 1 || parallel > 16 {
		return nil, core.ErrInvalidArgument
	}
	seen := map[string]bool{}
	for _, w := range specs {
		if w.PageSize < 0 || w.PageSize > core.MaxPageSize || !core.ValidToken(w.Name, 128) || seen[w.Name] || w.Scan == nil || w.Interval <= 0 || w.Interval > time.Duration(math.MaxInt64/256) || w.Timeout <= 0 || w.Timeout > 9*time.Minute {
			return nil, core.ErrInvalidArgument
		}
		seen[w.Name] = true
	}
	ctx, stop := context.WithCancel(storage.WorkerAdmission(parent))
	r := &Registry{stop, make(chan struct{})}
	slots := make(chan struct{}, parallel)
	var loops sync.WaitGroup
	// A bounded set of waiters may queue behind a wallet. Dropping a busy
	// wallet here would starve a second pending job on the same wallet.

	type resourceLock struct {
		gate chan struct{}
		refs int
	}
	locks := map[string]*resourceLock{}
	var resourcesMu sync.Mutex
	for _, w := range specs {
		if w.PageSize == 0 {
			w.PageSize = 32
		}
		loops.Add(1)
		go func() {
			defer loops.Done()
			var jobs sync.WaitGroup
			defer jobs.Wait()
			warnings := newRetryLog(w.Logger, instance, w.Name)
			scan := func(tick time.Time) {
				for after := ""; ctx.Err() == nil; {
					page, next, e := w.Scan(ctx, after, w.PageSize)
					if e == nil && len(page) > w.PageSize {
						e = core.ErrResourceLimited
					}
					if e != nil {
						if ctx.Err() == nil {
							nextScan := tick.Add(w.Interval)
							if tick.IsZero() {
								nextScan = time.Now().Add(w.Interval)
							}
							warnings.record(ctx, "", e, nextScan)
						}
						return
					}
					for _, j := range page {
						if ctx.Err() != nil {
							return
						}
						if !core.ValidToken(j.ID, 128) || !core.ValidToken(j.Resource, 192) || j.Run == nil {
							continue
						}
						select {
						case slots <- struct{}{}:
						case <-ctx.Done():
							return
						}
						resourcesMu.Lock()
						lock := locks[j.Resource]
						if lock == nil {
							lock = &resourceLock{gate: make(chan struct{}, 1)}
							locks[j.Resource] = lock
						}
						lock.refs++
						resourcesMu.Unlock()
						jobs.Add(1)
						go func() {
							defer jobs.Done()
							defer func() {
								resourcesMu.Lock()
								lock.refs--
								if lock.refs == 0 {
									delete(locks, j.Resource)
								}
								resourcesMu.Unlock()
								<-slots
							}()
							select {
							case lock.gate <- struct{}{}:
							case <-ctx.Done():
								return
							}
							defer func() { <-lock.gate }()
							execute(ctx, db, instance, w, j, warnings)
						}()
					}
					if next == "" || next <= after {
						warnings.record(ctx, "", nil, time.Time{})
						return
					}
					after = next
				}
			}
			if w.Immediate {
				scan(time.Time{})
			}
			ticker := time.NewTicker(w.Interval)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case tick := <-ticker.C:
					scan(tick)
				}
			}
		}()
	}
	go func() { loops.Wait(); close(r.done) }()
	return r, nil
}
func execute(ctx context.Context, db storage.UnitOfWork, id core.InstanceID, w Worker, j Job, warnings *retryLog) {
	done, err := op.BeginWork(ctx)
	if err != nil {
		return
	}
	defer done()
	var nonce [16]byte
	rand.Read(nonce[:])
	lease := storage.WorkClaim{Instance: id, Worker: w.Name, Job: j.ID, Resource: j.Resource, Token: hex.EncodeToString(nonce[:])}
	var held bool
	deadline := time.Now().UTC().Add(w.Timeout)
	err = db.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		var e error
		lease, held, e = tx.Work().Acquire(tx.Context(), lease, time.Now().UTC(), deadline.Add(5*time.Second))
		return e
	})
	if err != nil || !held || ctx.Err() != nil {
		return
	}
	call, cancel := context.WithDeadline(ctx, deadline)
	err = j.Run(call)
	cancel()
	// Cancel leaves the lease to expire. Unknown commits resume through the
	// use case's durable state, never by replaying a signing round here.
	if ctx.Err() != nil {
		return
	}
	var next time.Time
	finishErr := db.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		now := time.Now().UTC()
		if err != nil {
			delay := 5 * time.Minute
			if w.PollOnError {
				delay = w.Interval
			} else if retryable(err) {
				delay = min(delay, w.Interval*(1<<min(lease.Attempts, 8)))
			}
			next = now.Add(delay)
		}
		return tx.Work().Finish(tx.Context(), lease, now, next)
	})
	if finishErr == nil {
		warnings.record(ctx, j.ID, err, next)
	}
}
func retryable(e error) bool {
	for _, transient := range []error{context.DeadlineExceeded, core.ErrResourceLimited, core.ErrTransactionInUse, core.ErrVersionConflict, core.ErrInstanceSealed, core.ErrWalletLocked, core.ErrInvalidLease, core.ErrCommitUnknown, core.ErrSigningUncertain, core.ErrStorageUnavailable, core.ErrAuthenticationUnavailable, core.ErrAuthorizationUnavailable} {
		if errors.Is(e, transient) {
			return true
		}
	}
	return false
}
