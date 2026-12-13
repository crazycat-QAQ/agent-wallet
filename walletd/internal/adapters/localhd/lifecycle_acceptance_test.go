package localhd

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"encoding/gob"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/btcsuite/btcd/btcutil/v2/hdkeychain"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	walletmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	"github.com/crazycat-QAQ/agent-wallet/walletd/tests/canary"
)

func TestHDPrivateBuffersGCAndExceptionalExitCanaries(t *testing.T) {
	for _, mode := range []string{"normal", "error", "panic", "goexit", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			scan := canary.New(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			root := hdOpen(t, ctx, bytes.Repeat([]byte{0x6f}, 64), hdTestGuard{ctx: ctx}).(*rootKeyHandle)
			rootRaw := hdOwnedBuffer(root.key)
			scan.Add(t, "root-private-scalar", rootRaw)
			scan.Add(t, "root-xprv", []byte(root.key.String()))
			var child walletmodel.ChildKeyHandle
			var childRaw []byte
			var limbs []big.Word
			var private *ecdsa.PrivateKey
			var output bytes.Buffer
			log := slog.New(slog.NewJSONHandler(&output, nil))
			probe := func(v any) {
				container := struct{ Value any }{v}
				for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X"} {
					fmt.Fprintf(&output, verb, container)
				}
				log.Info("synthetic private handle probe", "container", container)
				raw, e := json.Marshal(container)
				if !errors.Is(e, domaincore.ErrSecretEncoding) || len(raw) != 0 {
					t.Error("private handle could be encoded")
				}
				_ = gob.NewEncoder(&output).Encode(container)
			}
			probe(root)
			returned, panicked := false, false
			var resultErr error
			done := make(chan struct{})
			go func() {
				defer close(done)
				defer func() { root.Destroy(); <-root.Cleared() }()
				defer func() { panicked = recover() != nil }()
				resultErr = (BIP32Deriver{}).DerivePrivateHandle(ctx, root, hdPath(t, "m/44'/60'/0'/0/9"), func(h walletmodel.ChildKeyHandle) error {
					child = h
					probe(child)
					return h.(*childKeyHandle).use(ctx, func(k *hdkeychain.ExtendedKey) error {
						childRaw = hdOwnedBuffer(k)
						scan.Add(t, "child-private-scalar", childRaw)
						scan.Add(t, "child-xprv", []byte(k.String()))
						return withSigningKey(k, func(key *ecdsa.PrivateKey, _ [33]byte) error {
							private, limbs = key, key.D.Bits()
							runtime.GC()
							if key.D.Sign() == 0 || !validPrivateNode(k) || !validPrivateNode(root.key) {
								t.Error("GC revoked a live private operation")
							}
							switch mode {
							case "error":
								return errors.New("private child dependency error")
							case "panic":
								panic("private signing panic")
							case "goexit":
								runtime.Goexit()
							case "cancel":
								cancel()
							}
							return nil
						})
					})
				})
				returned = true
			}()
			hdAssertCleared(t, done)
			if child == nil || private == nil || len(limbs) == 0 || panicked != (mode == "panic") || returned != (mode != "panic" && mode != "goexit") {
				t.Fatal("intended private-key exit was not exercised")
			}
			if mode == "normal" && resultErr != nil || (mode == "error" || mode == "cancel") && resultErr == nil {
				t.Fatal("unexpected private operation outcome")
			}
			runtime.GC()
			hdAssertCleared(t, child.Cleared())
			hdAssertCleared(t, root.Cleared())
			hdZero(t, rootRaw)
			hdZero(t, childRaw)
			if private.D.Sign() != 0 {
				t.Fatal("ECDSA scalar was not destroyed")
			}
			for _, word := range limbs {
				if word != 0 {
					t.Fatal("ECDSA big.Int backing buffer was not cleared")
				}
			}
			fmt.Fprintln(&output, resultErr)
			scan.Check(t, "HD formatting/logs/encoding/errors", output.Bytes())
			// Include a dedicated temporary output surface, never scan the repo's
			// public vector corpus or write any live private key representation.
			directory := t.TempDir()
			if e := os.WriteFile(filepath.Join(directory, "hd-probe.snapshot"), output.Bytes(), 0600); e != nil {
				t.Fatal(e)
			}
			scan.Tree(t, directory)
			runtime.KeepAlive(private)
		})
	}
}
