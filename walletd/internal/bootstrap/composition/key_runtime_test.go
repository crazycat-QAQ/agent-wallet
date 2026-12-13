package composition

import (
	"context"
	"errors"
	"strings"
	"testing"

	startupconfig "github.com/crazycat-QAQ/agent-wallet/walletd/internal/bootstrap/config"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
)

func TestKeyRuntimeFactoryStartsSealed(t *testing.T) {
	cfg, err := startupconfig.DecodeConfig(strings.NewReader(validConfig))
	if err != nil {
		t.Fatal(err)
	}
	r, err := NewKeyRuntime(unusedKeyStore{}, "instance-1", cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close(context.Background())
	status, err := r.InstanceLocker().Status(context.Background(), "instance-1")
	if err != nil || status.Unlocked {
		t.Fatal("factory started unsealed")
	}
	lease := secretmodel.InstanceUnlockLease{InstanceID: "instance-1", Token: [32]byte{1}}
	h, err := r.Instances().Open(context.Background(), "instance-1", lease)
	if !errors.Is(err, domaincore.ErrInstanceSealed) || h != nil {
		t.Fatal("forged lease accepted")
	}
	device, err := r.Devices().Open(context.Background(), lease)
	if !errors.Is(err, domaincore.ErrInstanceSealed) || device != nil {
		t.Fatal("production runtime did not install sealed identity capability")
	}
	if _, err = NewKeyRuntime(unusedKeyStore{}, "instance-1", startupconfig.Config{}); !errors.Is(err, domaincore.ErrInvalidArgument) {
		t.Fatal("missing limits accepted")
	}
}
