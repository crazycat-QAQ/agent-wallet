//go:build linux || darwin

package wallet_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcutil/v2/hdkeychain"
	chaincfg "github.com/btcsuite/btcd/chaincfg/v2"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/bip39mnemonic"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/entropy"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/envelopecipher"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/keyderivation"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/localhd"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/password"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/sqlite"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/keyruntime"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/wallet"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	walletmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	cryptoports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/crypto"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	walletports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/wallet"
	"github.com/crazycat-QAQ/agent-wallet/walletd/tests/canary"
)

type hdOpenObserver struct {
	inner walletports.LocalHDRootOpener
	seed  secretmodel.SecretBytes
	root  walletmodel.RootKeyHandle
	guard walletports.HDKeyGuard
	after func() error
}

func (o *hdOpenObserver) OpenRoot(c context.Context, b walletmodel.RootKeyBinding, i walletmodel.LocalHDRootIdentity, s secretmodel.SecretBytes, g walletports.HDKeyGuard) (walletmodel.RootKeyHandle, error) {
	o.seed, o.guard = s, g
	h, e := o.inner.OpenRoot(c, b, i, s, g)
	o.root = h
	if e == nil && o.after != nil {
		e = o.after()
	}
	return h, e
}
func hdDerivationService(t *testing.T, r *keyruntime.KeyRuntime, opener walletports.LocalHDRootOpener, cipher cryptoports.EnvelopeCipher) *wallet.LocalHDDerivation {
	t.Helper()
	a, e := keyruntime.NewWalletDerivationRuntime(r, cipher, opener)
	expect(t, e, nil)
	s, e := wallet.NewLocalHDDerivation(a, localhd.BIP32Deriver{})
	expect(t, e, nil)
	return s
}
func hdDeriveReq(t *testing.T, f hdCandidateFixture, v walletmodel.LocalHDCandidate) walletmodel.LocalHDDeriveRequest {
	t.Helper()
	p, e := walletmodel.ParseDerivationPath("m/44'/60'/0'/0/5")
	expect(t, e, nil)
	return walletmodel.LocalHDDeriveRequest{Root: v.Root.Creation.Binding, BackendID: walletmodel.LocalHDBackendID, Path: p, Lease: unlockWallet(t, f.r, f.password, v.Wallet.Ref)}
}
func assertHDClosed(t *testing.T, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("HD key cleanup did not complete")
	}
}

func TestHDDerivationRealEncryptedSeedRestartAndPasswordChange(t *testing.T) {
	f := newHDCandidateFixture(t, true)
	ctx := context.Background()
	phrase := testSecret(t, "CANARY-HD-derive-passphrase-9a285")
	v, e := f.importWords(t, "derive-real", &phrase)
	expect(t, e, nil)
	q := hdDeriveReq(t, f, v)
	observer := &hdOpenObserver{inner: localhd.BIP32Deriver{}}
	s := hdDerivationService(t, f.r, observer, envelopecipher.XChaCha20Poly1305{})
	got, e := s.DerivePublic(ctx, q)
	expect(t, e, nil)
	if got.Validate() != nil || got.Path != q.Path || got.Root != q.Root {
		t.Fatal("public binding changed")
	}
	// Independent use of the already pinned SDK in test code, never Application.
	material, e := (bip39mnemonic.Importer{}).Import(ctx, testSecret(t, candidateWords), &phrase)
	expect(t, e, nil)
	defer material.Destroy()
	if e = func() error {
		master, e := hdkeychain.NewKeyFromString(hdSeedRoot(t, material.Seed))
		if e != nil {
			return e
		}
		defer master.Zero()
		indices, e := q.Path.Indices()
		if e != nil {
			return e
		}
		node := master
		for _, index := range indices {
			child, e := node.Derive(index)
			if e != nil {
				return e
			}
			if node != master {
				node.Zero()
			}
			node = child
		}
		defer node.Zero()
		pub, e := node.ECPubKey()
		if e == nil && !bytes.Equal(got.PublicKey[:], pub.SerializeCompressed()) {
			t.Fatal("wrong persisted seed/path")
		}
		return e
	}(); e != nil {
		t.Fatal(e)
	}
	assertHDClosed(t, observer.root.Cleared())
	assertHDClosed(t, observer.seed.Cleared())
	var child walletmodel.ChildKeyHandle
	expect(t, s.DerivePrivateHandle(ctx, q, func(h walletmodel.ChildKeyHandle) error { child = h; return nil }), nil)
	assertHDClosed(t, child.Cleared())
	assertHDClosed(t, observer.root.Cleared())
	scan := canary.New(t)
	addSecretCanary(t, scan, "seed", material.Seed)
	addSecretCanary(t, scan, "password", f.password)
	addSecretCanary(t, scan, "phrase", phrase)
	scan.Check(t, "public result", []byte(fmt.Sprintf("%+v", got)))
	scan.Check(t, "handle", []byte(fmt.Sprintf("%#v", child)))
	scan.Tree(t, f.opts.Directory.Path)
	next := testSecret(t, "CANARY-HD-next-unlock-password-7c8b1")
	_, e = f.r.PasswordChanges().ChangeWalletPassword(ctx, v.Wallet.Ref, secretmodel.PasswordChangeRequest{OperationID: "derive-password", OldPassword: f.password, NewPassword: next})
	expect(t, e, nil)
	if out, e := s.DerivePublic(ctx, q); e == nil || out != (walletmodel.DerivedPublicKey{}) {
		t.Fatal("old lease survived password change")
	}
	q.Lease = unlockWallet(t, f.r, next, v.Wallet.Ref)
	again, e := s.DerivePublic(ctx, q)
	expect(t, e, nil)
	if again != got {
		t.Fatal("password change changed derived key")
	}
	closeRuntime(t, f.r)
	expect(t, f.store.Close(ctx), nil)
	reopened, e := sqlite.Open(ctx, f.opts)
	expect(t, e, nil)
	t.Cleanup(func() { expect(t, reopened.Close(ctx), nil) })
	r, e := keyruntime.NewKeyRuntime(reopened, entropy.System{}, keyderivation.HKDFSHA256{}, password.Registry{}, runtimeOptions())
	expect(t, e, nil)
	t.Cleanup(func() { closeRuntime(t, r) })
	s = hdDerivationService(t, r, localhd.BIP32Deriver{}, envelopecipher.XChaCha20Poly1305{})
	if _, e = s.DerivePublic(ctx, q); e == nil {
		t.Fatal("restart restored a lease")
	}
	unsealRuntime(t, r, f.password)
	q.Lease = unlockWallet(t, r, next, v.Wallet.Ref)
	after, e := s.DerivePublic(ctx, q)
	expect(t, e, nil)
	if after != got {
		t.Fatal("restart changed derived key")
	}
}

// Test-only root serialization, never a public API or stored result.
func hdSeedRoot(t *testing.T, seed secretmodel.SecretBytes) string {
	t.Helper()
	var encoded string
	e := seed.Use(func(raw []byte) error {
		root, e := hdkeychain.NewMaster(raw, &chaincfg.MainNetParams)
		if e != nil {
			return e
		}
		defer root.Zero()
		encoded = root.String()
		return nil
	})
	expect(t, e, nil)
	return encoded
}

func TestHDDerivationRejectsForgedScopePurposeAndStaleGrants(t *testing.T) {
	f := newHDCandidateFixture(t, false)
	ctx := context.Background()
	v, e := f.importWords(t, "derive-boundaries", nil)
	expect(t, e, nil)
	q := hdDeriveReq(t, f, v)
	s := hdDerivationService(t, f.r, localhd.BIP32Deriver{}, envelopecipher.XChaCha20Poly1305{})
	for _, mutate := range []func(*walletmodel.LocalHDDeriveRequest){
		func(r *walletmodel.LocalHDDeriveRequest) { r.Lease.Token[0] ^= 1 },
		func(r *walletmodel.LocalHDDeriveRequest) { r.Root.Ref.WalletID = "other-wallet" },
		func(r *walletmodel.LocalHDDeriveRequest) { r.Root.KeyRef = "other-key" },
		func(r *walletmodel.LocalHDDeriveRequest) { r.BackendID = "other-backend" },
		func(r *walletmodel.LocalHDDeriveRequest) { r.Path = walletmodel.DerivationPath{} },
	} {
		bad := q
		mutate(&bad)
		if out, e := s.DerivePublic(ctx, bad); e == nil || out != (walletmodel.DerivedPublicKey{}) {
			t.Fatal("forged derivation request succeeded")
		}
	}
	wrongPurpose, e := f.r.WalletLocker().Unlock(ctx, v.Wallet.Ref, secretmodel.UnlockRequest{Password: f.password, Policy: secretmodel.UnlockPolicy{Purposes: []secretmodel.SecretPurpose{secretmodel.PurposeMnemonic}}})
	expect(t, e, nil)
	q.Lease = wrongPurpose
	if _, e = s.DerivePublic(ctx, q); !errors.Is(e, domaincore.ErrInvalidLease) {
		t.Fatal("non-seed lease accepted", e)
	}
	q.Lease = unlockWallet(t, f.r, f.password, v.Wallet.Ref)
	old := q.Lease
	q.Lease = unlockWallet(t, f.r, f.password, v.Wallet.Ref)
	revoked := q
	revoked.Lease = old
	if _, e = s.DerivePublic(ctx, revoked); e == nil {
		t.Fatal("replaced lease accepted")
	}
	expect(t, f.r.WalletLocker().Lock(ctx, v.Wallet.Ref), nil)
	if _, e = s.DerivePublic(ctx, q); e == nil {
		t.Fatal("locked wallet derived")
	}
	q.Lease = unlockWallet(t, f.r, f.password, v.Wallet.Ref)
	expect(t, f.r.InstanceLocker().Seal(ctx, testInstance), nil)
	if _, e = s.DerivePublic(ctx, q); e == nil {
		t.Fatal("sealed instance derived")
	}
}

func TestHDDerivationDetectsChangedSeedSnapshotAndCleansFailure(t *testing.T) {
	for _, mode := range []string{"blob-cas", "wallet-cas", "partial-root-error", "bad-aad", "bad-ciphertext"} {
		t.Run(mode, func(t *testing.T) {
			f := newHDCandidateFixture(t, false)
			ctx := context.Background()
			v, e := f.importWords(t, "derive-stale", nil)
			expect(t, e, nil)
			q := hdDeriveReq(t, f, v)
			mutate := func() error {
				return f.store.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
					if mode == "wallet-cas" {
						current, e := tx.Wallets().Get(tx.Context(), v.Wallet.Ref)
						if e != nil {
							return e
						}
						old := current.Version
						current.Version++
						current.UpdatedAt = current.UpdatedAt.Add(time.Nanosecond)
						return tx.Wallets().CompareAndSet(tx.Context(), old, current)
					}
					ref, e := v.Root.Secret(secretmodel.SecretSeed)
					if e != nil {
						return e
					}
					blob, version, e := tx.Secrets().Get(tx.Context(), ref)
					if e != nil {
						return e
					}
					if mode == "bad-aad" {
						blob.AADHash[0] ^= 1
					}
					if mode == "bad-ciphertext" {
						blob.Ciphertext[0] ^= 1
					}
					_, e = tx.Secrets().Put(tx.Context(), ref, &version, blob)
					return e
				})
			}
			observer := &hdOpenObserver{inner: localhd.BIP32Deriver{}}
			if mode == "partial-root-error" {
				observer.after = func() error { return errors.New("PRIVATE-CANARY") }
			} else if strings.HasPrefix(mode, "bad-") {
				expect(t, mutate(), nil)
			} else {
				observer.after = mutate
			}
			s := hdDerivationService(t, f.r, observer, envelopecipher.XChaCha20Poly1305{})
			out, e := s.DerivePublic(ctx, q)
			if e == nil || out != (walletmodel.DerivedPublicKey{}) || strings.Contains(e.Error(), "PRIVATE-CANARY") {
				t.Fatal("stale/unauthenticated root released output", e)
			}
			if observer.root != nil {
				assertHDClosed(t, observer.root.Cleared())
				assertHDClosed(t, observer.seed.Cleared())
			}
		})
	}
}

func TestHDDerivationLockSealCloseAndExpiryDrainCurrentCall(t *testing.T) {
	for _, mode := range []string{"lock", "seal", "close", "expiry", "cancel", "replace"} {
		t.Run(mode, func(t *testing.T) {
			f := newHDCandidateFixture(t, false)
			v, e := f.importWords(t, "derive-drain", nil)
			expect(t, e, nil)
			q := hdDeriveReq(t, f, v)
			if mode == "expiry" {
				q.Lease, e = f.r.WalletLocker().Unlock(context.Background(), v.Wallet.Ref, secretmodel.UnlockRequest{Password: f.password, Policy: secretmodel.UnlockPolicy{Duration: time.Second, Purposes: []secretmodel.SecretPurpose{secretmodel.PurposeSeed}}})
				expect(t, e, nil)
			}
			observer := &hdOpenObserver{inner: localhd.BIP32Deriver{}}
			s := hdDerivationService(t, f.r, observer, envelopecipher.XChaCha20Poly1305{})
			entered, resume := make(chan struct{}), make(chan struct{})
			done := make(chan error, 1)
			var child walletmodel.ChildKeyHandle
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			go func() {
				done <- s.DerivePrivateHandle(ctx, q, func(h walletmodel.ChildKeyHandle) error { child = h; close(entered); <-resume; return nil })
			}()
			<-entered
			limited, stop := context.WithTimeout(context.Background(), 30*time.Millisecond)
			defer stop()
			switch mode {
			case "lock":
				expect(t, f.r.WalletLocker().Lock(limited, v.Wallet.Ref), context.DeadlineExceeded)
			case "seal":
				expect(t, f.r.InstanceLocker().Seal(limited, testInstance), context.DeadlineExceeded)
			case "close":
				expect(t, f.r.Close(limited), context.DeadlineExceeded)
			case "replace":
				unlockWallet(t, f.r, f.password, v.Wallet.Ref)
			case "cancel":
				cancel()
			case "expiry":
				select {
				case <-observer.guard.Context().Done():
				case <-time.After(2 * time.Second):
					t.Fatal("lease did not expire")
				}
			}
			select {
			case <-observer.root.Cleared():
				t.Fatal("runtime released root before call drained")
			default:
			}
			close(resume)
			if e := <-done; e == nil {
				t.Fatal("revoked call succeeded")
			}
			assertHDClosed(t, child.Cleared())
			assertHDClosed(t, observer.root.Cleared())
			assertHDClosed(t, observer.seed.Cleared())
			if mode == "lock" {
				expect(t, f.r.WalletLocker().Lock(context.Background(), v.Wallet.Ref), nil)
			}
		})
	}
}

type hdPartialDecrypt struct {
	cryptoports.EnvelopeCipher
	output  secretmodel.SecretBytes
	failure error
}

func (c hdPartialDecrypt) Decrypt(context.Context, secretmodel.EncryptedSecretEnvelope, secretmodel.SecretAAD, secretmodel.DataKeyHandle) (secretmodel.SecretBytes, error) {
	return c.output, c.failure
}

func TestHDDerivationRejectsAndClearsPartialOrIncorrectSeed(t *testing.T) {
	f := newHDCandidateFixture(t, false)
	ctx := context.Background()
	v, e := f.importWords(t, "derive-wrong-plaintext", nil)
	expect(t, e, nil)
	q := hdDeriveReq(t, f, v)
	for _, mode := range []string{"partial-error", "wrong-size", "wrong-seed"} {
		t.Run(mode, func(t *testing.T) {
			size := 64
			if mode == "wrong-size" {
				size = 32
			}
			plain, e := secretmodel.NewSecretBytes(bytes.Repeat([]byte{0x69}, size))
			expect(t, e, nil)
			defer plain.Destroy()
			var failure error
			if mode == "partial-error" {
				failure = errors.New("PRIVATE-CANARY")
			}
			s := hdDerivationService(t, f.r, localhd.BIP32Deriver{}, hdPartialDecrypt{EnvelopeCipher: envelopecipher.XChaCha20Poly1305{}, output: plain, failure: failure})
			out, e := s.DerivePublic(ctx, q)
			if e == nil || out != (walletmodel.DerivedPublicKey{}) || strings.Contains(e.Error(), "PRIVATE-CANARY") {
				t.Fatal("partial or wrong seed accepted")
			}
			assertHDClosed(t, plain.Cleared())
		})
	}
}

func TestHDDerivationPanicClearsRootAndChildBeforeUnwinding(t *testing.T) {
	f := newHDCandidateFixture(t, false)
	v, e := f.importWords(t, "derive-panic", nil)
	expect(t, e, nil)
	q := hdDeriveReq(t, f, v)
	o := &hdOpenObserver{inner: localhd.BIP32Deriver{}}
	s := hdDerivationService(t, f.r, o, envelopecipher.XChaCha20Poly1305{})
	var child walletmodel.ChildKeyHandle
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("test callback did not panic")
			}
		}()
		_ = s.DerivePrivateHandle(context.Background(), q, func(h walletmodel.ChildKeyHandle) error { child = h; panic("test callback panic") })
	}()
	assertHDClosed(t, child.Cleared())
	assertHDClosed(t, o.root.Cleared())
	assertHDClosed(t, o.seed.Cleared())
	expect(t, f.r.WalletLocker().Lock(context.Background(), v.Wallet.Ref), nil)
}
