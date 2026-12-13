package composition

import (
	"context"
	"errors"
	startupconfig "github.com/crazycat-QAQ/agent-wallet/walletd/internal/bootstrap/config"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	walletmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	"strings"
	"testing"
)

func TestLocalHDDerivationFactoryKeepsProductionSealed(t *testing.T) {
	cfg, e := startupconfig.DecodeConfig(strings.NewReader(validConfig))
	if e != nil {
		t.Fatal(e)
	}
	r, e := NewKeyRuntime(unusedKeyStore{}, "instance-1", cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer r.Close(context.Background())
	s, e := newLocalHDDerivation(r)
	if e != nil {
		t.Fatal(e)
	}
	p, e := walletmodel.ParseDerivationPath("m/44'/60'/0'/0/0")
	if e != nil {
		t.Fatal(e)
	}
	ref := domaincore.WalletRef{InstanceID: "instance-1", WalletID: "wallet"}
	out, e := s.DerivePublic(context.Background(), walletmodel.LocalHDDeriveRequest{Root: walletmodel.RootKeyBinding{Ref: ref, KeyRef: "key"}, BackendID: walletmodel.LocalHDBackendID, Path: p, Lease: secretmodel.WalletUnlockLease{Ref: ref, Token: [32]byte{1}}})
	if !errors.Is(e, domaincore.ErrInstanceSealed) || out != (walletmodel.DerivedPublicKey{}) {
		t.Fatal("fixed composition bypassed sealed instance", e)
	}
	if _, e = newLocalHDDerivation(nil); !errors.Is(e, domaincore.ErrInvalidArgument) {
		t.Fatal("nil runtime accepted")
	}
}
