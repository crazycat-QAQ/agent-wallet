//go:build linux || darwin

package wallet_test

import (
	"bytes"
	"context"
	"errors"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/bip39mnemonic"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/localhd"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/wallet"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	walletmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	walletports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/wallet"
)

type retainingHDGenerator struct {
	walletports.MnemonicGenerator
	hold func(secretmodel.SecretBytes)
	mode string
}

func (g retainingHDGenerator) Generate(ctx context.Context) (walletmodel.GeneratedMnemonicMaterial, error) {
	m, e := g.MnemonicGenerator.Generate(ctx)
	if e == nil {
		// The redundant words are application-owned, even though encryption
		// uses the entropy encoding rather than this word buffer.
		g.hold(m.Mnemonic)
		if g.mode == "error" {
			e = errors.New("private generator partial-result error")
		}
	}
	return m, e
}

type interruptedHDRoot struct{ mode string }

func (d interruptedHDRoot) RootIdentity(c context.Context, seed secretmodel.SecretBytes) (walletmodel.LocalHDRootIdentity, error) {
	if d.mode == "panic" {
		panic("private root calculation panic")
	}
	if d.mode == "goexit" {
		runtime.Goexit()
	}
	return (localhd.RootDeriver{}).RootIdentity(c, seed)
}

func TestHDCreationDrainsMaterialOnNormalErrorPanicAndGoexit(t *testing.T) {
	for _, mode := range []string{"normal", "error", "panic", "goexit"} {
		t.Run(mode, func(t *testing.T) {
			f := newHDCandidateFixture(t, false)
			entered, resume, cleared := make(chan struct{}), make(chan struct{}), make(chan struct{})
			var raw []byte
			var retained secretmodel.SecretBytes
			hold := func(k secretmodel.SecretBytes) {
				retained = k
				go func() {
					defer close(cleared)
					_ = k.Use(func(b []byte) error { raw = b; close(entered); <-resume; return nil })
				}()
				<-entered
			}
			var once sync.Once
			finish := func() {
				once.Do(func() {
					retained.Destroy()
					close(resume)
					select {
					case <-cleared:
					case <-time.After(3 * time.Second):
						t.Error("material callback did not exit")
					}
				})
			}
			t.Cleanup(finish)
			s, e := wallet.NewLocalHDCandidates(f.runtime, retainingHDGenerator{bip39mnemonic.Generator{}, hold, mode}, bip39mnemonic.Importer{}, interruptedHDRoot{mode})
			expect(t, e, nil)
			returned := make(chan struct{})
			go func() {
				defer close(returned)
				defer func() { _ = recover() }()
				_, _ = s.Create(context.Background(), f.req("creation-drain"))
			}()
			select {
			case <-entered:
			case <-time.After(3 * time.Second):
				t.Fatal("material use did not start")
			}
			deadline := time.NewTimer(3 * time.Second)
			defer deadline.Stop()
			for retained.Len() != 0 {
				select {
				case <-deadline.C:
					t.Fatal("creation did not reach material destruction")
				case <-time.After(time.Millisecond):
				}
			}
			runtime.GC()
			bounded, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
			expect(t, f.r.Close(bounded), context.DeadlineExceeded)
			cancel()
			select {
			case <-returned:
				t.Fatal("application released the session before its material cleared")
			default:
			}
			finish()
			select {
			case <-returned:
			case <-time.After(3 * time.Second):
				t.Fatal("creation failed to drain")
			}
			runtime.GC()
			if len(raw) == 0 || !bytes.Equal(raw, make([]byte, len(raw))) {
				t.Fatal("application-owned words survived explicit destruction")
			}
			expect(t, retained.Use(func([]byte) error { t.Fatal("destroyed words were usable"); return nil }), domaincore.ErrSecretDestroyed)
			expect(t, f.r.Close(context.Background()), nil)
		})
	}
}
