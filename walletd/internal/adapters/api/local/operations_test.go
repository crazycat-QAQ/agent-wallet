//go:build linux || darwin

package local

import (
	"context"
	op "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/operations"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestLivenessIndependentOfReadinessAndAdminBoundary(t *testing.T) {
	calls := 0
	down := func(context.Context) bool { calls++; return false }
	for _, tc := range []struct {
		path   string
		admin  bool
		status int
	}{{"/live", false, 200}, {"/ready", false, 404}, {"/operations/storage-health", false, 404}, {"/ready", true, 503}, {"/live", true, 200}} {
		h := operationRoutes(http.NotFoundHandler(), &Operations{Ready: down, Storage: down}, tc.admin, nil)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", tc.path, nil))
		if w.Code != tc.status {
			t.Fatal(tc, w.Code)
		}
	}
	if calls != 1 {
		t.Fatal("unexpected dependency probes", calls)
	}
}

func TestAdmissionDependsOnListenerAndVerb(t *testing.T) {
	for _, tc := range []struct {
		path  string
		admin bool
		want  op.Resource
	}{
		{"/v1/wallets/pair-backup/addresses:derive", false, op.Agent},
		{"/v1/admin/wallets/pair-backup:unlock", true, op.Ingress},
		{"/v1/admin/wallets/W1:mpc-restore", true, op.Recovery},
		{"/v1/admin/transactions/R9:reconcile-repair", true, op.Ingress},
		{"/peer/v1/tasks/F1", true, op.MPC},
		{"/v1/admin/pairings:prepare", true, op.Pairing},
	} {
		if got := requestResource(tc.path, tc.admin); got != tc.want {
			t.Fatal(tc, got)
		}
	}
}
