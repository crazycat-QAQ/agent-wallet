//go:build linux || darwin

package local

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	evmports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/evm"
)

type deadlineWriter struct {
	*httptest.ResponseRecorder
	deadline time.Time
}

func (w *deadlineWriter) SetWriteDeadline(deadline time.Time) error {
	w.deadline = deadline
	return nil
}

func TestSigningConfirmBudgetStaysOnTheReserveCeiling(t *testing.T) {
	const route = 30 * time.Second
	body := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started := time.Now()
		ordinary, _ := r.Context().Deadline()
		if got := ordinary.Sub(started); got < 25*time.Second || got > 31*time.Second {
			t.Fatalf("route deadline %s", got)
		}
		extended, stop := evmports.UseSigningBudget(r.Context())
		defer stop()
		deadline, ok := extended.Deadline()
		if !ok {
			t.Fatal("missing extended deadline")
		}
		if got := deadline.Sub(started); got < 55*time.Second || got > 61*time.Second {
			t.Fatalf("signing deadline %s", got)
		}
		writer := w.(*deadlineWriter)
		if writer.deadline.Before(deadline.Add(4*time.Second)) || writer.deadline.After(deadline.Add(6*time.Second)) {
			t.Fatalf("write deadline %s vs %s", writer.deadline, deadline)
		}
	})
	handler := withRoutes(http.NotFoundHandler(), body, route)
	req := httptest.NewRequest(http.MethodPost, "/v1/transactions/tx-1:confirm", nil)
	rec := &deadlineWriter{ResponseRecorder: httptest.NewRecorder()}
	handler.ServeHTTP(rec, req)
}

func TestSigningConfirmBudgetPreservesDisconnectAndShorterCallerDeadline(t *testing.T) {
	body := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		parent, stopParent := context.WithTimeout(context.Background(), 2*time.Second)
		defer stopParent()
		// Re-install against this shorter parent the same way the route does.
		ctx := evmports.WithSigningBudget(parent, signingBudget(parent, w))
		extended, stop := evmports.UseSigningBudget(ctx)
		defer stop()
		deadline, ok := extended.Deadline()
		if !ok || time.Until(deadline) > 3*time.Second {
			t.Fatalf("shorter caller deadline not kept: %v", deadline)
		}
		disconnected, cancelParent := context.WithCancel(context.Background())
		live := evmports.WithSigningBudget(disconnected, signingBudget(disconnected, w))
		child, stopChild := evmports.UseSigningBudget(live)
		defer stopChild()
		cancelParent()
		select {
		case <-child.Done():
		case <-time.After(time.Second):
			t.Fatal("caller disconnect did not cancel signing")
		}
	})
	handler := withRoutes(http.NotFoundHandler(), body, 30*time.Second)
	req := httptest.NewRequest(http.MethodPost, "/v1/transactions/tx-1:confirm", nil)
	handler.ServeHTTP(&deadlineWriter{ResponseRecorder: httptest.NewRecorder()}, req)
}

func TestOrdinaryRoutesKeepTheShortDeadline(t *testing.T) {
	paths := []struct {
		method, path string
	}{
		{http.MethodPost, "/v1/transactions/tx-1:confirm-async"},
		{http.MethodGet, "/v1/transactions/tx-1:confirm"},
		{http.MethodPost, "/v1/transactions:prepare"},
		{http.MethodPost, "/v1/transactions/:confirm"},
		{http.MethodPost, "/v1/transactions/tx-1:confirm-repair"},
		{http.MethodPost, "/v1/transactions/-bad:confirm"},
		{http.MethodPost, "/v1/wallets/tx-1"},
	}
	for _, path := range paths {
		t.Run(path.method+" "+path.path, func(t *testing.T) {
			body := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				started := time.Now()
				extended, stop := evmports.UseSigningBudget(r.Context())
				defer stop()
				deadline, ok := extended.Deadline()
				if !ok {
					t.Fatal("missing route deadline")
				}
				if got := deadline.Sub(started); got < 25*time.Second || got > 31*time.Second {
					t.Fatalf("deadline %s", got)
				}
				if rec, ok := w.(*deadlineWriter); ok && !rec.deadline.IsZero() {
					t.Fatal("write deadline extended")
				}
			})
			handler := withRoutes(http.NotFoundHandler(), body, 30*time.Second)
			req := httptest.NewRequest(path.method, path.path, nil)
			handler.ServeHTTP(&deadlineWriter{ResponseRecorder: httptest.NewRecorder()}, req)
		})
	}
}
