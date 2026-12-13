package composition

import (
	"context"
	"errors"
	"testing"

	startupconfig "github.com/crazycat-QAQ/agent-wallet/walletd/internal/bootstrap/config"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
)

func TestAuthenticatorFactoryRejectsInvalidConfigurationAndMessages(t *testing.T) {
	if _, e := NewAuthenticators(nil, "instance-1", startupconfig.Config{NodeRole: domaincore.RoleLocal}); !errors.Is(e, domaincore.ErrInvalidArgument) {
		t.Fatal("nil storage accepted")
	}
	if _, e := NewAuthenticators(unusedKeyStore{}, "instance-1", startupconfig.Config{}); !errors.Is(e, domaincore.ErrInvalidArgument) {
		t.Fatal("unknown role accepted")
	}
	s, e := NewAuthenticators(unusedKeyStore{}, "instance-1", startupconfig.Config{NodeRole: domaincore.RoleLocal})
	if e != nil {
		t.Fatal(e)
	}
	p, e := s.VerifyAgentRequest(context.Background(), identitymodel.SignedAgentRequest{})
	if !errors.Is(e, domaincore.ErrAuthenticationFailed) || p != nil {
		t.Fatal("invalid message reached storage")
	}
}
