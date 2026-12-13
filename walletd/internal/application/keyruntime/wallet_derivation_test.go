//go:build linux || darwin

package keyruntime

import (
	"context"
	"testing"
	"time"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/bip39mnemonic"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/localhd"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/wallet"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	walletmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

func TestHDDerivationChecksLiveOwnerDeviceTrust(t *testing.T) {
	for _, subject := range []string{"owner", "device"} {
		t.Run(subject, func(t *testing.T) {
			r, store, req, _ := deviceRuntimeFixture(t, true, domaincore.RoleLocal)
			ctx := context.Background()
			lease, e := r.InstanceLocker().Unseal(ctx, testInstance, unlockRequest(req.Password, secretmodel.ScopeInstance))
			expect(t, e, nil)
			creation, e := NewWalletCreationRuntime(r, r.identity.cipher)
			expect(t, e, nil)
			candidates, e := wallet.NewLocalHDCandidates(creation, bip39mnemonic.Generator{}, bip39mnemonic.Importer{}, localhd.RootDeriver{})
			expect(t, e, nil)
			v, e := candidates.ImportMnemonic(ctx, walletmodel.LocalHDCandidateRequest{InstanceID: testInstance, CreationID: "live-hd-trust", Lease: lease, Password: req.Password}, testSecret(t, "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"), nil)
			expect(t, e, nil)
			wlease, e := r.WalletLocker().Unlock(ctx, v.Wallet.Ref, secretmodel.UnlockRequest{Password: req.Password, Policy: secretmodel.UnlockPolicy{Purposes: []secretmodel.SecretPurpose{secretmodel.PurposeSeed}}})
			expect(t, e, nil)
			access, e := NewWalletDerivationRuntime(r, r.identity.cipher, localhd.BIP32Deriver{})
			expect(t, e, nil)
			service, e := wallet.NewLocalHDDerivation(access, localhd.BIP32Deriver{})
			expect(t, e, nil)
			path, e := walletmodel.ParseDerivationPath("m/44'/60'/0'/0/0")
			expect(t, e, nil)
			q := walletmodel.LocalHDDeriveRequest{Root: v.Root.Creation.Binding, BackendID: walletmodel.LocalHDBackendID, Path: path, Lease: wlease}
			_, e = service.DerivePublic(ctx, q)
			expect(t, e, nil)
			expect(t, store.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
				if subject == "owner" {
					v, e := tx.Identity().GetActiveOwner(tx.Context(), testInstance)
					if e != nil {
						return e
					}
					old := v.Version
					v.Status = identitymodel.CredentialSuspended
					v.Version++
					v.UpdatedAt = v.UpdatedAt.Add(time.Nanosecond)
					return tx.Identity().CompareAndSetOwner(tx.Context(), old, v)
				}
				checkpoint, e := r.identity.readCheckpoint(tx.Context(), tx, testInstance)
				if e != nil {
					return e
				}
				v := checkpoint.deviceCredential
				old := v.Version
				v.Status = identitymodel.CredentialSuspended
				v.Version++
				v.UpdatedAt = v.UpdatedAt.Add(time.Nanosecond)
				return tx.Identity().CompareAndSetDevice(tx.Context(), old, v)
			}), nil)
			out, e := service.DerivePublic(ctx, q)
			if e == nil || out != (walletmodel.DerivedPublicKey{}) {
				t.Fatal("revoked trust still derived a public key")
			}
		})
	}
}
