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

func TestProductionWalletServiceStartsLocked(t *testing.T) {
	var factory func(storageports.UnitOfWork) (*keyruntime.WalletKeys, error) = newWalletKeyService
	s, err := factory(unusedKeyStore{})
	if err != nil {
		t.Fatal(err)
	}
	l := secretmodel.WalletUnlockLease{Ref: domaincore.WalletRef{InstanceID: "instance-1", WalletID: "wallet-1"}, Token: [32]byte{1}}
	h, err := s.Open(context.Background(), l.Ref, l)
	if !errors.Is(err, domaincore.ErrWalletLocked) || h != nil {
		t.Fatal("fabricated wallet lease accepted")
	}
	if _, err = factory(nil); !errors.Is(err, domaincore.ErrInvalidArgument) {
		t.Fatal("nil store accepted")
	}
}
