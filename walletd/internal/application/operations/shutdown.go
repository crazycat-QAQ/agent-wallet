package operations

import (
	"sync"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
)

// ShutdownCoordinator is shared by all business listeners and worker jobs of
// one node. Nested key/RPC calls made by admitted work remain available.
type ShutdownCoordinator struct {
	mu      sync.Mutex
	pending int
	drained chan struct{}
}

func (s *ShutdownCoordinator) BeginWork() (func(), error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.drained != nil {
		return nil, core.ErrNodeStopping
	}
	s.pending++
	return sync.OnceFunc(func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.pending--
		if s.drained != nil && s.pending == 0 {
			close(s.drained)
		}
	}), nil
}

func (s *ShutdownCoordinator) StopNew() <-chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.drained == nil {
		s.drained = make(chan struct{})
		if s.pending == 0 {
			close(s.drained)
		}
	}
	return s.drained
}

func (s *ShutdownCoordinator) Stopping() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.drained != nil
}
