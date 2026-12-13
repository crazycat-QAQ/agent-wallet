package localhd

import (
	"bytes"
	"context"
	"encoding/gob"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcutil/v2/hdkeychain"
	chaincfg "github.com/btcsuite/btcd/chaincfg/v2"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	walletmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	"github.com/crazycat-QAQ/agent-wallet/walletd/tests/hdvectors"
)

type hdTestGuard struct {
	ctx   context.Context
	check func(context.Context) error
}

func (g hdTestGuard) Context() context.Context { return g.ctx }
func (g hdTestGuard) Check(ctx context.Context) error {
	if g.check != nil {
		return g.check(ctx)
	}
	return g.ctx.Err()
}
func hdBinding() walletmodel.RootKeyBinding {
	return walletmodel.RootKeyBinding{Ref: domaincore.WalletRef{InstanceID: "hd-instance", WalletID: "hd-wallet"}, KeyRef: "hd-key"}
}
func hdPath(t testing.TB, s string) walletmodel.DerivationPath {
	t.Helper()
	p, e := walletmodel.ParseDerivationPath(s)
	if e != nil {
		t.Fatal(e)
	}
	return p
}
func hdOpen(t testing.TB, ctx context.Context, seed []byte, guard hdTestGuard) walletmodel.RootKeyHandle {
	t.Helper()
	value, e := secretmodel.NewSecretBytes(seed)
	if e != nil {
		t.Fatal(e)
	}
	defer value.Destroy()
	key, e := hdkeychain.NewMaster(seed, &chaincfg.MainNetParams)
	if e != nil {
		t.Fatal(e)
	}
	defer key.Zero()
	expected, e := publicIdentity(key)
	if e != nil {
		t.Fatal(e)
	}
	h, e := (BIP32Deriver{}).OpenRoot(ctx, hdBinding(), expected, value, guard)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { h.Destroy(); <-h.Cleared() })
	return h
}
func hdAssertCleared(t testing.TB, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("private key did not drain")
	}
}
func hdOwnedBuffer(key *hdkeychain.ExtendedKey) []byte {
	return reflect.ValueOf(key).Elem().FieldByName("key").Bytes()
}
func hdZero(t testing.TB, raw []byte) {
	t.Helper()
	if len(raw) == 0 || !bytes.Equal(raw, make([]byte, len(raw))) {
		t.Fatal("owned private scalar not cleared")
	}
}

func TestOfficialBIP32DeriverHandles(t *testing.T) {
	for _, v := range hdvectors.BIP32(t).Vectors {
		root := hdOpen(t, context.Background(), decodePublicHex(t, v.SeedHex), hdTestGuard{ctx: context.Background()})
		for _, n := range v.Nodes {
			t.Run(v.ID+"/"+n.Path, func(t *testing.T) {
				p := hdPath(t, n.Path)
				answer, e := hdkeychain.NewKeyFromString(n.XPub)
				if e != nil {
					t.Fatal(e)
				}
				defer answer.Zero()
				pub, e := answer.ECPubKey()
				if e != nil {
					t.Fatal(e)
				}
				got, e := (BIP32Deriver{}).DerivePublic(context.Background(), root, p)
				if e != nil || got.Validate() != nil || got.Root != hdBinding() || got.Path != p || !bytes.Equal(got.PublicKey[:], pub.SerializeCompressed()) {
					t.Fatal("public derivation differs from official answer", e)
				}
				if p.IsRoot() {
					return
				}
				var retained walletmodel.ChildKeyHandle
				var raw []byte
				e = (BIP32Deriver{}).DerivePrivateHandle(context.Background(), root, p, func(h walletmodel.ChildKeyHandle) error {
					retained = h
					if h.ChildBinding() != (walletmodel.ChildKeyBinding{Root: hdBinding(), Path: p}) {
						t.Fatal("child binding changed")
					}
					return h.(*childKeyHandle).use(context.Background(), func(k *hdkeychain.ExtendedKey) error {
						raw = hdOwnedBuffer(k)
						if k.String() != n.XPrv {
							t.Fatal("private scalar, chain code or metadata differs from official answer")
						}
						return nil
					})
				})
				if e != nil {
					t.Fatal(e)
				}
				hdAssertCleared(t, retained.Cleared())
				hdZero(t, raw)
				if e = retained.(*childKeyHandle).use(context.Background(), func(*hdkeychain.ExtendedKey) error { t.Fatal("retained child usable"); return nil }); e != domaincore.ErrSecretDestroyed {
					t.Fatal(e)
				}
			})
		}
		root.Destroy()
		hdAssertCleared(t, root.Cleared())
	}
}

func TestHDHandlesRevokeCopiesAndDrainActiveUses(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	root := hdOpen(t, ctx, bytes.Repeat([]byte{0x67}, 64), hdTestGuard{ctx: ctx})
	copyRoot := *root.(*rootKeyHandle)
	rootRaw := hdOwnedBuffer(root.(*rootKeyHandle).key)
	entered, resume := make(chan struct{}), make(chan struct{})
	var child walletmodel.ChildKeyHandle
	var raw []byte
	done := make(chan error, 1)
	go func() {
		done <- (BIP32Deriver{}).DerivePrivateHandle(ctx, root, hdPath(t, "m/0'/1"), func(h walletmodel.ChildKeyHandle) error {
			child = h
			copyChild := *h.(*childKeyHandle)
			return copyChild.use(ctx, func(k *hdkeychain.ExtendedKey) error { raw = hdOwnedBuffer(k); close(entered); <-resume; return nil })
		})
	}()
	<-entered
	if _, e := (BIP32Deriver{}).DerivePublic(context.Background(), root, hdPath(t, "m/1")); e != domaincore.ErrSecretInUse {
		t.Fatal("concurrent root operation accepted", e)
	}
	copyRoot.Destroy()
	cancel()
	select {
	case <-root.Cleared():
		t.Fatal("root released during active private use")
	default:
	}
	if _, e := (BIP32Deriver{}).DerivePublic(context.Background(), root, hdPath(t, "m/1")); e == nil {
		t.Fatal("destroyed root usable")
	}
	close(resume)
	if e := <-done; e == nil {
		t.Fatal("late private operation succeeded")
	}
	hdAssertCleared(t, child.Cleared())
	hdAssertCleared(t, root.Cleared())
	hdZero(t, raw)
	hdZero(t, rootRaw)
}

func TestHDHandlesErrorPanicExpiryAndRedaction(t *testing.T) {
	for _, mode := range []string{"error", "panic", "cancel", "guard", "success"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			stale := false
			root := hdOpen(t, ctx, bytes.Repeat([]byte{0x49}, 64), hdTestGuard{ctx: ctx, check: func(context.Context) error {
				if stale {
					return errors.New("PRIVATE-CANARY")
				}
				return nil
			}})
			var child walletmodel.ChildKeyHandle
			var raw []byte
			run := func() (e error) {
				defer func() {
					if r := recover(); r != nil && mode != "panic" {
						panic(r)
					}
				}()
				return (BIP32Deriver{}).DerivePrivateHandle(ctx, root, hdPath(t, "m/44'/60'/0'/0/9"), func(h walletmodel.ChildKeyHandle) error {
					child = h
					if strings.Contains(fmt.Sprintf("%#v", h), "PRIVATE") {
						t.Fatal("format leaked handle")
					}
					if _, e := json.Marshal(struct{ Key any }{h}); !errors.Is(e, domaincore.ErrSecretEncoding) {
						t.Fatal("JSON encoded private handle")
					}
					var output bytes.Buffer
					if e := gob.NewEncoder(&output).Encode(h); !errors.Is(e, domaincore.ErrSecretEncoding) && (e == nil || !strings.Contains(e.Error(), string(domaincore.ErrSecretEncoding))) {
						t.Fatal("gob encoded private handle")
					}
					return h.(*childKeyHandle).use(ctx, func(k *hdkeychain.ExtendedKey) error {
						raw = hdOwnedBuffer(k)
						switch mode {
						case "error":
							return errors.New("PRIVATE-CANARY")
						case "panic":
							panic("test panic")
						case "cancel":
							cancel()
						case "guard":
							stale = true
						}
						return nil
					})
				})
			}
			e := run()
			if mode == "success" && e != nil {
				t.Fatal(e)
			}
			if mode != "success" && mode != "panic" && (e == nil || strings.Contains(e.Error(), "PRIVATE-CANARY")) {
				t.Fatal("failure leaked or succeeded", e)
			}
			hdAssertCleared(t, child.Cleared())
			hdZero(t, raw)
		})
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	root := hdOpen(t, ctx, bytes.Repeat([]byte{0x31}, 64), hdTestGuard{ctx: ctx})
	<-ctx.Done()
	hdAssertCleared(t, root.Cleared())
	if _, e := (BIP32Deriver{}).DerivePublic(context.Background(), root, hdPath(t, "m/0")); e == nil {
		t.Fatal("expired root usable")
	}
}

func TestBIP32ExactIndexFailureClearsIntermediateKeys(t *testing.T) {
	root := hdOpen(t, context.Background(), bytes.Repeat([]byte{0x45}, 64), hdTestGuard{ctx: context.Background()}).(*rootKeyHandle)
	var buffers [][]byte
	calls := 0
	_, _, e := derivePath(context.Background(), root.hdKeyLife, root.key, hdPath(t, "m/1/2/3"), func(k *hdkeychain.ExtendedKey, index uint32) (*hdkeychain.ExtendedKey, error) {
		calls++
		if index != uint32(calls) {
			t.Fatal("silently changed requested index")
		}
		child, e := k.Derive(index)
		if child != nil {
			buffers = append(buffers, hdOwnedBuffer(child))
		}
		if calls == 2 {
			return child, hdkeychain.ErrInvalidChild
		}
		return child, e
	})
	if e != domaincore.ErrKeyDerivation || calls != 2 {
		t.Fatal("invalid child did not fail closed")
	}
	for _, b := range buffers {
		hdZero(t, b)
	}
	if _, e := (BIP32Deriver{}).DerivePublic(context.Background(), root, hdPath(t, "m/1")); e != nil {
		t.Fatal("intermediate cleanup destroyed parent")
	}
}

func TestBIP32DeriverRejectsMismatchedRootAndBadInput(t *testing.T) {
	seed, e := secretmodel.NewSecretBytes(bytes.Repeat([]byte{0x56}, 64))
	if e != nil {
		t.Fatal(e)
	}
	defer seed.Destroy()
	expected, e := (RootDeriver{}).RootIdentity(context.Background(), seed)
	if e != nil {
		t.Fatal(e)
	}
	expected.ChainCode[0] ^= 1
	h, e := (BIP32Deriver{}).OpenRoot(context.Background(), hdBinding(), expected, seed, hdTestGuard{ctx: context.Background()})
	if h != nil || e != domaincore.ErrSecretAuthentication {
		t.Fatal("seed adopted under another root")
	}
	root := hdOpen(t, context.Background(), bytes.Repeat([]byte{0x56}, 64), hdTestGuard{ctx: context.Background()})
	for _, p := range []walletmodel.DerivationPath{{}, hdPath(t, "m")} {
		if e := (BIP32Deriver{}).DerivePrivateHandle(context.Background(), root, p, func(walletmodel.ChildKeyHandle) error { t.Fatal("invalid child callback ran"); return nil }); e != domaincore.ErrInvalidArgument {
			t.Fatal(e)
		}
	}
	if _, e := (BIP32Deriver{}).DerivePublic(nil, root, hdPath(t, "m/0")); e != domaincore.ErrInvalidArgument {
		t.Fatal(e)
	}
	if _, e := (BIP32Deriver{}).DerivePublic(context.Background(), nil, hdPath(t, "m/0")); e != domaincore.ErrInvalidArgument {
		t.Fatal(e)
	}
	p := hdPath(t, "m"+strings.Repeat("/0", walletmodel.MaxDerivationDepth))
	if got, e := (BIP32Deriver{}).DerivePublic(context.Background(), root, p); e != nil || got.Path.Depth() != 255 {
		t.Fatal("maximum valid path rejected", e)
	}
}

func FuzzBIP32ScopedDerivation(f *testing.F) {
	f.Add([]byte{0, 1, 0, 2})
	f.Add([]byte{255, 0, 9, 4, 12, 3})
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) == 0 || len(raw) > 12 {
			return
		}
		root := hdOpen(t, context.Background(), bytes.Repeat([]byte{0x62}, 64), hdTestGuard{ctx: context.Background()})
		indices := make([]uint32, len(raw))
		for i, v := range raw {
			indices[i] = uint32(v & 127)
			if v&128 != 0 {
				indices[i] |= walletmodel.HardenedDerivationBit
			}
		}
		p, e := walletmodel.DerivationPathFromIndices(indices)
		if e != nil {
			t.Fatal(e)
		}
		public, e := (BIP32Deriver{}).DerivePublic(context.Background(), root, p)
		if e != nil {
			t.Fatal(e)
		}
		var child walletmodel.ChildKeyHandle
		e = (BIP32Deriver{}).DerivePrivateHandle(context.Background(), root, p, func(h walletmodel.ChildKeyHandle) error {
			child = h
			return h.(*childKeyHandle).use(context.Background(), func(k *hdkeychain.ExtendedKey) error {
				v, e := publicIdentity(k)
				if e == nil && v.PublicKey != public.PublicKey {
					t.Fatal("public/private path diverged")
				}
				return e
			})
		})
		if e != nil {
			t.Fatal(e)
		}
		hdAssertCleared(t, child.Cleared())
	})
}

func TestHDOpenRootCancellationAndGuardPanicShareOneCleanupOwner(t *testing.T) {
	for i := 0; i < 20; i++ {
		func() {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			raw := bytes.Repeat([]byte{0x73}, 64)
			seed, e := secretmodel.NewSecretBytes(raw)
			if e != nil {
				t.Fatal(e)
			}
			defer seed.Destroy()
			master, e := hdkeychain.NewMaster(raw, &chaincfg.MainNetParams)
			if e != nil {
				t.Fatal(e)
			}
			defer master.Zero()
			expected, e := publicIdentity(master)
			if e != nil {
				t.Fatal(e)
			}
			calls := 0
			guard := hdTestGuard{ctx: ctx, check: func(context.Context) error {
				calls++
				if calls == 3 {
					cancel()
					panic("test final-guard panic")
				}
				return nil
			}}
			defer func() {
				if recover() == nil || calls != 3 {
					t.Fatal("final guard panic was not exercised")
				}
			}()
			_, _ = (BIP32Deriver{}).OpenRoot(ctx, hdBinding(), expected, seed, guard)
		}()
	}
}

func TestBIP32RejectsZeroIntermediateBeforeDerivingDescendants(t *testing.T) {
	root := hdOpen(t, context.Background(), bytes.Repeat([]byte{0x39}, 64), hdTestGuard{ctx: context.Background()}).(*rootKeyHandle)
	var invalid *hdkeychain.ExtendedKey
	calls := 0
	result, _, e := derivePath(context.Background(), root.hdKeyLife, root.key, hdPath(t, "m/0'/1'"), func(parent *hdkeychain.ExtendedKey, index uint32) (*hdkeychain.ExtendedKey, error) {
		calls++
		if calls == 1 {
			invalid = hdkeychain.NewExtendedKey(bytes.Clone(chaincfg.MainNetParams.HDPrivateKeyID[:]), make([]byte, 32), make([]byte, 32), make([]byte, 4), 1, index, true)
			return invalid, nil
		}
		return parent.Derive(index)
	})
	if result != nil {
		defer result.Zero()
	}
	if e != domaincore.ErrKeyDerivation || calls != 1 {
		t.Fatal("zero intermediate key was used to derive another index")
	}
	if invalid.IsPrivate() {
		t.Fatal("invalid intermediate was not cleared")
	}
}
