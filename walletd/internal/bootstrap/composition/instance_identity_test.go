package composition

import (
	"context"
	"errors"
	"testing"

	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
)

func TestInstanceIdentityInitializerFactory(t *testing.T) {
	if _, err := NewInstanceIdentityInitializer(nil); !errors.Is(err, domaincore.ErrInvalidArgument) {
		t.Fatal("nil storage accepted")
	}
	s, err := NewInstanceIdentityInitializer(unusedKeyStore{})
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.Initialize(context.Background(), identitymodel.InstanceIdentityInitRequest{})
	if !errors.Is(err, domaincore.ErrInvalidArgument) || got != (identitymodel.InstanceIdentityInitResult{}) {
		t.Fatal("invalid bootstrap input reached storage")
	}
}
