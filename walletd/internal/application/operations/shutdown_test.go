package operations

import (
	"errors"
	"testing"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
)

func TestShutdownWaitsForAdmittedWork(t *testing.T) {
	var s ShutdownCoordinator
	first, err := s.BeginWork()
	if err != nil {
		t.Fatal(err)
	}
	second, err := s.BeginWork()
	if err != nil {
		t.Fatal(err)
	}
	drain := s.StopNew()
	if !s.Stopping() || s.StopNew() != drain {
		t.Fatal("lost shutdown fence")
	}
	if _, err = s.BeginWork(); !errors.Is(err, core.ErrNodeStopping) {
		t.Fatal(err)
	}
	first()
	first()
	select {
	case <-drain:
		t.Fatal("drained before last handler")
	default:
	}
	second()
	select {
	case <-drain:
	default:
		t.Fatal("last handler did not drain")
	}
}
