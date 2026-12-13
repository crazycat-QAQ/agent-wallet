//go:build linux || darwin

package wallet_test

import (
	"context"
	"testing"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/bip39mnemonic"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/localhd"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/wallet"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	walletmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
)

type brokenBackupRuntime struct {
	mode     string
	identity walletmodel.LocalHDBackupIdentity
	material walletmodel.ImportedMnemonicMaterial
}

func (r brokenBackupRuntime) WithBackupMaterial(c context.Context, q walletmodel.LocalHDBackupRequest, use func(context.Context, walletmodel.LocalHDBackupIdentity, walletmodel.ImportedMnemonicMaterial) error) error {
	if r.mode == "omit" {
		return nil
	}
	_ = use(c, r.identity, r.material)
	if r.mode == "repeat" {
		_ = use(c, r.identity, r.material)
	}
	return nil // Deliberately broken: ignores callback errors.
}

type unusedBackupCreation struct{ wallet.CreationRuntime }

func TestBackupCreateRejectsMissingRepeatedAndFailedRuntimeCallbacks(t *testing.T) {
	ctx := context.Background()
	material, e := (bip39mnemonic.Importer{}).Import(ctx, testSecret(t, "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"), nil)
	expect(t, e, nil)
	defer material.Destroy()
	root, e := (localhd.RootDeriver{}).RootIdentity(ctx, material.Seed)
	expect(t, e, nil)
	i := walletmodel.LocalHDBackupIdentity{Binding: walletmodel.RootKeyBinding{Ref: walletRef("backup-wallet"), KeyRef: "root"}, Environment: "test", BackendID: walletmodel.LocalHDBackendID, Root: root, Encoding: material.Encoding}
	q := walletmodel.LocalHDBackupRequest{Root: i.Binding, BackendID: i.BackendID, Lease: secretmodel.WalletUnlockLease{Ref: i.Binding.Ref, Token: [32]byte{1}}}
	key, e := (localhd.SeedRecoveryPackageCodec{}).GenerateKey(ctx)
	expect(t, e, nil)
	defer key.Destroy()
	for _, mode := range []string{"omit", "repeat", "failed"} {
		bad := material
		if mode == "failed" {
			bad.Seed = testSecret(t, "wrong-size-seed")
		}
		s, e := wallet.NewLocalHDBackups(brokenBackupRuntime{mode: mode, identity: i, material: bad}, unusedBackupCreation{}, localhd.SeedRecoveryPackageCodec{}, bip39mnemonic.BIP39MnemonicCodec{}, bip39mnemonic.Importer{}, localhd.RootDeriver{})
		expect(t, e, nil)
		if pkg, e := s.Create(ctx, q, key); e == nil || pkg.Len() != 0 {
			t.Fatal("broken backup runtime produced false success", mode)
		}
	}
}
