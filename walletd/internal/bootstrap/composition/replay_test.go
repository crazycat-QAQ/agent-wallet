package composition

import (
	"context"
	"errors"
	"testing"

	startupconfig "github.com/crazycat-QAQ/agent-wallet/walletd/internal/bootstrap/config"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
)

func TestReplayFactoryUsesFixedInstanceAndRole(t *testing.T) {
	if _, e := NewReplayGuard(nil, "instance-1", startupconfig.Config{NodeRole: domaincore.RoleLocal}); !errors.Is(e, domaincore.ErrInvalidArgument) {
		t.Fatal("nil store accepted")
	}
	if _, e := NewReplayGuard(unusedKeyStore{}, "instance-1", startupconfig.Config{}); !errors.Is(e, domaincore.ErrInvalidArgument) {
		t.Fatal("unknown role accepted")
	}
	s, e := NewReplayGuard(unusedKeyStore{}, "instance-1", startupconfig.Config{NodeRole: domaincore.RoleLocal})
	if e != nil {
		t.Fatal(e)
	}
	r, e := s.Execute(context.Background(), nil, identitymodel.ReplayExecution{}, nil)
	if !errors.Is(e, domaincore.ErrAuthenticationFailed) || r.Operation.Result != nil {
		t.Fatal("unauthenticated call reached storage")
	}
}
