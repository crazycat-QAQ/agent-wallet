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

func TestBackupReadinessFactoryCannotBypassMissingDurableState(t *testing.T) {
	cfg, e := startupconfig.DecodeConfig(strings.NewReader(validConfig))
	if e != nil {
		t.Fatal(e)
	}
	r, e := NewKeyRuntime(unusedKeyStore{}, "instance-1", cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer r.Close(context.Background())
	s, e := newLocalHDBackupReadiness(r)
	if e != nil {
		t.Fatal(e)
	}
	ref := domaincore.WalletRef{InstanceID: "instance-1", WalletID: "wallet"}
	q := walletmodel.LocalHDBackupReadyRequest{Backup: walletmodel.LocalHDBackupRequest{Root: walletmodel.RootKeyBinding{Ref: ref, KeyRef: "root"}, BackendID: walletmodel.LocalHDBackendID, Lease: secretmodel.WalletUnlockLease{Ref: ref, Token: [32]byte{1}}}, CreationID: "creation", VerificationID: "verify"}
	if _, e := newLocalHDBackupReadiness(nil); e != domaincore.ErrInvalidArgument {
		t.Fatal("nil readiness runtime accepted")
	}
	if q.Validate() != nil {
		t.Fatal("fixture request malformed")
	}
	// Shape is not verification. The runtime never borrows a supplied token
	// or opens a key if the authoritative checkpoint lookup is unavailable.
	pkg, e := walletmodel.NewLocalHDRecoveryPackage([]byte("not-a-backup"))
	if e != nil {
		t.Fatal(e)
	}
	key, e := (localhd.SeedRecoveryPackageCodec{}).GenerateKey(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	defer key.Destroy()
	if out, e := s.MarkReady(context.Background(), q, pkg, key); e == nil || out.Verification.VerificationID != "" {
		t.Fatal("factory trusted claimed verification")
	}
}
