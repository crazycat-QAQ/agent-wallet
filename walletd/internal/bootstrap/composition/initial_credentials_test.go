package composition

import (
	"context"
	"errors"
	"testing"

	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
)

func TestInitialCredentialRegistrarFactory(t *testing.T) {
	if _, err := NewInitialCredentialRegistrar(nil); !errors.Is(err, domaincore.ErrInvalidArgument) {
		t.Fatal("nil storage accepted")
	}
	s, err := NewInitialCredentialRegistrar(unusedKeyStore{})
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Ensure(context.Background(), ""); !errors.Is(err, domaincore.ErrInvalidArgument) {
		t.Fatal("invalid ID reached storage")
	}
}
