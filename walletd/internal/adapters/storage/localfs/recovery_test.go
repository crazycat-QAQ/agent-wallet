//go:build linux || darwin

package localfs

import (
	"bytes"
	"context"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/recovery"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	"os"
	"path/filepath"
	"testing"
)

func recoveryFixture() model.Envelope {
	return model.Envelope{Version: 1, Identity: model.Identity{Kind: model.LocalHD, HD: wallet.LocalHDBackupIdentity{Binding: wallet.RootKeyBinding{Ref: core.WalletRef{InstanceID: "A", WalletID: "W1"}, KeyRef: "K1"}, Environment: "test", BackendID: wallet.LocalHDBackendID, Root: wallet.LocalHDRootIdentity{Curve: wallet.LocalHDCurve, PublicKey: [33]byte{2, 1}, ChainCode: [32]byte{1}}, Encoding: wallet.MnemonicFormat{Wordlist: wallet.BIP39EnglishWordlist, Version: 1}}}, Ciphertext: append([]byte("walletd/local-hd/recovery\x00\x00\x00\x00\x01"), bytes.Repeat([]byte{9}, 200)...)}
}
func TestRecoveryFilesImmutableReadbackAndFaults(t *testing.T) {
	ctx := context.Background()
	root := options(t).Path
	s := NewRecoveryFiles(Options{Path: root, DevelopmentMode: true})
	p := recoveryFixture()
	if e := s.Put(ctx, p); e != nil {
		t.Fatal(e)
	}
	if e := s.Put(ctx, p); e != nil {
		t.Fatal(e)
	}
	s = NewRecoveryFiles(Options{Path: root, DevelopmentMode: true})
	got, e := s.Get(ctx, p.ID())
	if e != nil || got.Identity != p.Identity || !bytes.Equal(got.Ciphertext, p.Ciphertext) {
		t.Fatal(e)
	}
	other := p.Clone()
	other.Identity.HD.Binding.Ref.WalletID = "W2"
	if s.Put(ctx, other) == nil {
		t.Fatal("changed identity")
	}
	if _, e = s.Get(ctx, "../x"); e == nil {
		t.Fatal("path traversal")
	}
	path := filepath.Join(root, p.ID())
	if e = os.Chmod(path, 0644); e != nil {
		t.Fatal(e)
	}
	if _, e = s.Get(ctx, p.ID()); e == nil {
		t.Fatal("public file")
	}
	os.Chmod(path, 0600)
	os.WriteFile(path, []byte("broken"), 0600)
	if _, e = s.Get(ctx, p.ID()); e == nil {
		t.Fatal("corruption")
	}
	os.Remove(path)
	if e = os.Symlink("/etc/passwd", path); e != nil {
		t.Fatal(e)
	}
	if _, e = s.Get(ctx, p.ID()); e == nil {
		t.Fatal("symlink")
	}
}
