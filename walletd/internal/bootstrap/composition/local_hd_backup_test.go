package composition

import (
	"context"
	"strings"
	"testing"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/localhd"
	startupconfig "github.com/crazycat-QAQ/agent-wallet/walletd/internal/bootstrap/config"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	walletmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
)

func TestLocalHDBackupFactoryKeepsSealedRuntimeClosed(t *testing.T) {
	cfg, e := startupconfig.DecodeConfig(strings.NewReader(validConfig))
	if e != nil {
		t.Fatal(e)
	}
	r, e := NewKeyRuntime(unusedKeyStore{}, "instance-1", cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer r.Close(context.Background())
	s, e := newLocalHDBackups(r)
	if e != nil {
		t.Fatal(e)
	}
	key, e := (localhd.SeedRecoveryPackageCodec{}).GenerateKey(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	defer key.Destroy()
	ref := domaincore.WalletRef{InstanceID: "instance-1", WalletID: "wallet"}
	pkg, e := s.Create(context.Background(), walletmodel.LocalHDBackupRequest{Root: walletmodel.RootKeyBinding{Ref: ref, KeyRef: "root"}, BackendID: walletmodel.LocalHDBackendID, Lease: secretmodel.WalletUnlockLease{Ref: ref, Token: [32]byte{1}}}, key)
	if e != domaincore.ErrInstanceSealed || pkg.Len() != 0 {
		t.Fatal("backup factory bypassed sealed runtime", e)
	}
	if _, e := newLocalHDBackups(nil); e != domaincore.ErrInvalidArgument {
		t.Fatal("nil runtime accepted")
	}
}
