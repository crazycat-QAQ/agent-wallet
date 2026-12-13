//go:build linux || darwin

package sqlite

import (
	"context"
	"errors"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"testing"
	"time"
)

func TestWorkerLeaseSurvivesRestartAndFencesStaleCompletion(t *testing.T) {
	opt := storeOptions(t)
	s := openStore(t, opt)
	ctx := context.Background()
	id := repoInstance(core.RolePolicy)
	if e := s.WithinTransaction(ctx, func(tx storage.TxPorts) error { return tx.Instances().Create(tx.Context(), id) }); e != nil {
		t.Fatal(e)
	}
	q := storage.WorkClaim{Instance: id.ID, Worker: "finality", Job: "nonce9", Resource: "wallet:W1", Token: "old"}
	now := time.Now().UTC().Truncate(time.Millisecond)
	claim := func(v storage.WorkClaim, at time.Time, want bool) storage.WorkClaim {
		t.Helper()
		var held bool
		e := s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
			var e error
			v, held, e = tx.Work().Acquire(tx.Context(), v, at, at.Add(time.Minute))
			return e
		})
		if e != nil || held != want {
			t.Fatal(held, e)
		}
		return v
	}
	finish := func(v storage.WorkClaim, at, next time.Time) error {
		return s.WithinTransaction(ctx, func(tx storage.TxPorts) error { return tx.Work().Finish(tx.Context(), v, at, next) })
	}
	old := claim(q, now, true)
	other := q
	other.Worker = "mirror"
	other.Token = "peer"
	claim(other, now, false)
	if e := s.Close(ctx); e != nil {
		t.Fatal(e)
	}
	s = openStore(t, opt)
	q.Token = "new"
	claim(q, now, false)
	at := now.Add(time.Minute)
	newLease := claim(q, at, true)
	if e := finish(old, at, time.Time{}); !errors.Is(e, core.ErrVersionConflict) {
		t.Fatal("stale lease", e)
	}
	if e := finish(newLease, at, at.Add(time.Minute)); e != nil {
		t.Fatal(e)
	}
	claim(q, at, false)
	last := claim(q, at.Add(time.Minute), true)
	if last.Attempts != 1 {
		t.Fatal(last)
	}
}

func TestForegroundWaitsForBackgroundWriter(t *testing.T) {
	s := openStore(t, storeOptions(t))
	ctx := context.Background()
	held := make(chan struct{})
	release := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- s.WithinTransaction(storage.WorkerAdmission(ctx), func(storage.TxPorts) error { close(held); <-release; return nil })
	}()
	<-held
	wait, cancel := context.WithTimeout(ctx, 25*time.Millisecond)
	defer cancel()
	err := s.WithinTransaction(wait, func(storage.TxPorts) error { t.Error("entered held writer"); return nil })
	close(release)
	if e := <-done; e != nil {
		t.Fatal(e)
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("foreground request did not wait", err)
	}
	if e := s.WithinTransaction(ctx, func(storage.TxPorts) error { return nil }); e != nil {
		t.Fatal(e)
	}
}
