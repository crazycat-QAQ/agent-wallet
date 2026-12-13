package composition

import (
	"context"
	"errors"
	"testing"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/keyruntime"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

// Storage would panic if used; a fabricated lease must be denied before any
// attempt to unwrap/load an IDK. There is no production unlock bypass factory.
type unusedKeyStore struct{ storageports.UnitOfWork }

func TestProductionInstanceServiceStartsSealed(t *testing.T) {
	var factory func(storageports.UnitOfWork) (*keyruntime.InstanceKeys, error) = newInstanceKeyService
	s, err := factory(unusedKeyStore{})
	if err != nil {
		t.Fatal(err)
	}
	lease := secretmodel.InstanceUnlockLease{InstanceID: "instance-1", Token: [32]byte{1}}
	handle, err := s.Open(context.Background(), lease.InstanceID, lease)
	if !errors.Is(err, domaincore.ErrInstanceSealed) || handle != nil {
		t.Fatal("production factory accepted caller lease")
	}
	if _, err = factory(nil); !errors.Is(err, domaincore.ErrInvalidArgument) {
		t.Fatal("nil store accepted")
	}
}
