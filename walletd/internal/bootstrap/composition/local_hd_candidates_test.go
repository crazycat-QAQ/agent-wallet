package composition

import (
	"context"
	"errors"
	"strings"
	"testing"

	startupconfig "github.com/crazycat-QAQ/agent-wallet/walletd/internal/bootstrap/config"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	walletmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
)

func TestLocalHDCandidateFactoryRequiresUnsealedInstance(t *testing.T) {
	cfg, err := startupconfig.DecodeConfig(strings.NewReader(validConfig))
	if err != nil {
		t.Fatal(err)
	}
	r, err := NewKeyRuntime(unusedKeyStore{}, "instance-1", cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close(context.Background())
	s, err := newLocalHDCandidates(r)
	if err != nil {
		t.Fatal(err)
	}
	pwd, err := secretmodel.NewSecretBytes([]byte("test-wallet-password"))
	if err != nil {
		t.Fatal(err)
	}
	defer pwd.Destroy()
	v, err := s.Create(context.Background(), walletmodel.LocalHDCandidateRequest{InstanceID: "instance-1", CreationID: "factory", Lease: secretmodel.InstanceUnlockLease{InstanceID: "instance-1", Token: [32]byte{1}}, Password: pwd})
	if !errors.Is(err, domaincore.ErrInstanceSealed) || v != (walletmodel.LocalHDCandidate{}) {
		t.Fatal("factory bypassed sealed runtime")
	}
	if _, err = newLocalHDCandidates(nil); !errors.Is(err, domaincore.ErrInvalidArgument) {
		t.Fatal("nil runtime accepted")
	}
}
