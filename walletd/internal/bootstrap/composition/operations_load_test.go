//go:build linux || darwin

package composition

import (
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	api "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/api/local"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/operations"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
)

func TestSlowClientAndLoadDuringDrain(t *testing.T) {
	// Keep the admission window fixed while network requests race.
	clock := time.Now()
	limits, err := operations.ConfiguredLimits(map[string]core.ResourceBudget{"agent": {Rate: 1, Burst: 1, Active: 1}}, nil, func() time.Time { return clock })
	if err != nil {
		t.Fatal(err)
	}
	entered := make(chan struct{})
	h := api.RequestAdmission(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(entered)
		if _, err := io.Copy(io.Discard, r.Body); err != nil {
			return
		}
		w.WriteHeader(204)
	}), limits, false)
	server := httptest.NewServer(h)
	defer server.Close()
	client := server.Client()
	client.Timeout = 10 * time.Second
	reader, writer := io.Pipe()
	defer writer.Close()
	send := func(body io.Reader) int {
		resp, err := client.Post(server.URL, "application/octet-stream", body)
		if err != nil {
			return 0
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, resp.Body)
		return resp.StatusCode
	}
	original := make(chan int, 1)
	go func() { original <- send(reader) }()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("slow client did not enter")
	}
	flood := func(want int) {
		var group sync.WaitGroup
		for range 64 {
			group.Add(1)
			go func() {
				defer group.Done()
				if got := send(nil); got != want {
					t.Errorf("status %d, want %d", got, want)
				}
			}()
		}
		group.Wait()
	}
	flood(429)
	drained := limits.StopNew()
	flood(503)
	select {
	case <-drained:
		t.Fatal("slow request lost")
	default:
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if status := <-original; status != 204 {
		t.Fatal(status)
	}
	select {
	case <-drained:
	case <-time.After(time.Second):
		t.Fatal("drain incomplete")
	}
}
