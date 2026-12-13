package composition

import (
	"context"
	"errors"
	"testing"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/keyruntime"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

func TestInstanceInitializerFactoryRejectsInvalidInput(t *testing.T) {
	var factory func(storageports.UnitOfWork) (*keyruntime.InstanceInitialization, error) = NewInstanceInitializer
	if _, err := factory(nil); !errors.Is(err, domaincore.ErrInvalidArgument) {
		t.Fatal("nil storage accepted")
	}
	svc, err := factory(unusedKeyStore{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = svc.Prepare(context.Background(), identitymodel.InstanceInitRequest{}); !errors.Is(err, domaincore.ErrInvalidArgument) {
		t.Fatal("empty input reached storage")
	}
}
