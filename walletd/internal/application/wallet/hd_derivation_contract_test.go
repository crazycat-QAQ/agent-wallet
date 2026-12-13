//go:build linux || darwin

package wallet_test

import (
	"context"
	"testing"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/envelopecipher"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/localhd"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/keyruntime"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/wallet"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	walletmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	walletports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/wallet"
)

type brokenDerivationRuntime struct {
	wallet.DerivationRuntime
	mode string
}

func (r brokenDerivationRuntime) WithRoot(c context.Context, q walletmodel.LocalHDDeriveRequest, use func(walletmodel.RootKeyHandle) error) error {
	if r.mode == "omit-root" {
		return nil
	}
	_ = r.DerivationRuntime.WithRoot(c, q, func(root walletmodel.RootKeyHandle) error {
		_ = use(root)
		if r.mode == "repeat-root" {
			_ = use(root)
		}
		return nil
	})
	return nil // Deliberately ignores failure at the capability boundary.
}

type brokenDeriver struct {
	walletports.BIP32Deriver
	mode string
}

func (d brokenDeriver) DerivePublic(c context.Context, root walletmodel.RootKeyHandle, p walletmodel.DerivationPath) (walletmodel.DerivedPublicKey, error) {
	result, e := d.BIP32Deriver.DerivePublic(c, root, p)
	if e == nil && d.mode == "bad-public" {
		result.Root.KeyRef = "substituted-key"
	}
	return result, e
}

func (d brokenDeriver) DerivePrivateHandle(c context.Context, root walletmodel.RootKeyHandle, p walletmodel.DerivationPath, use func(walletmodel.ChildKeyHandle) error) error {
	if d.mode == "omit-child" {
		return nil
	}
	e := d.BIP32Deriver.DerivePrivateHandle(c, root, p, func(child walletmodel.ChildKeyHandle) error {
		_ = use(child)
		if d.mode == "repeat-child" {
			_ = use(child)
		}
		return nil
	})
	if e == nil && d.mode == "late-error" {
		return domaincore.ErrInvalidLease
	}
	return e
}

func TestHDDerivationRejectsBrokenCapabilityCallbacks(t *testing.T) {
	f := newHDCandidateFixture(t, false)
	candidate, e := f.importWords(t, "callback-contract", nil)
	expect(t, e, nil)
	q := hdDeriveReq(t, f, candidate)
	runtime, e := keyruntime.NewWalletDerivationRuntime(f.r, envelopecipher.XChaCha20Poly1305{}, localhd.BIP32Deriver{})
	expect(t, e, nil)
	for _, mode := range []string{"omit-root", "repeat-root", "bad-public"} {
		t.Run("public/"+mode, func(t *testing.T) {
			s, e := wallet.NewLocalHDDerivation(brokenDerivationRuntime{runtime, mode}, brokenDeriver{localhd.BIP32Deriver{}, mode})
			expect(t, e, nil)
			if result, e := s.DerivePublic(context.Background(), q); e == nil || result != (walletmodel.DerivedPublicKey{}) {
				t.Fatal("broken runtime returned public derivation success")
			}
		})
	}
	for _, mode := range []string{"omit-root", "repeat-root", "omit-child", "repeat-child", "consumer-error", "late-error"} {
		t.Run("private/"+mode, func(t *testing.T) {
			s, e := wallet.NewLocalHDDerivation(brokenDerivationRuntime{runtime, mode}, brokenDeriver{localhd.BIP32Deriver{}, mode})
			expect(t, e, nil)
			calls := 0
			e = s.DerivePrivateHandle(context.Background(), q, func(walletmodel.ChildKeyHandle) error {
				calls++
				if mode == "consumer-error" {
					return domaincore.ErrAuthorizationDenied
				}
				return nil
			})
			if e == nil || calls > 1 {
				t.Fatal("broken runtime returned private success or repeated the consumer")
			}
		})
	}
}
