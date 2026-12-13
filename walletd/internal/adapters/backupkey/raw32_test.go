package backupkey

import (
	"bytes"
	"context"
	"encoding/hex"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	port "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/crypto"
	"testing"
)

func TestRaw32WrapIsScopedAndRevocable(t *testing.T) {
	c := context.Background()
	raw := bytes.Repeat([]byte{5}, 32)
	id, _ := wallet.RawRecoveryID(raw)
	ref := wallet.BackupProtection{Provider: wallet.BackupRaw32, KeyRef: hex.EncodeToString(id[:])}
	input, _ := secret.NewSecretBytes(raw)
	defer input.Destroy()
	reg := Local{}
	if _, e := reg.Open(c, wallet.BackupProtection{Provider: wallet.BackupAWSKMS, KeyRef: "arn:aws:kms:us-east-1:123456789012:key/example"}, input); e == nil {
		t.Fatal("uninstalled provider accepted")
	}
	p, e := reg.Open(c, ref, input)
	if e != nil {
		t.Fatal(e)
	}
	defer p.Close()
	dek, _ := secret.NewSecretBytes(bytes.Repeat([]byte{9}, 32))
	defer dek.Destroy()
	ctx := port.BackupWrapContext{AAD: []byte("test W1/A"), Salt: [32]byte{1}, Nonce: [24]byte{2}}
	wrapped, e := p.Wrap(c, ctx, dek)
	if e != nil {
		t.Fatal(e)
	}
	restored, e := p.Unwrap(c, ctx, wrapped)
	if e != nil {
		t.Fatal(e)
	}
	defer restored.Destroy()
	if e = restored.Use(func(b []byte) error {
		if !bytes.Equal(b, bytes.Repeat([]byte{9}, 32)) {
			t.Fatal("wrong DEK")
		}
		return nil
	}); e != nil {
		t.Fatal(e)
	}
	ctx.AAD = []byte("test W1/B")
	if _, e = p.Unwrap(c, ctx, wrapped); e == nil {
		t.Fatal("wrong context accepted")
	}
	p.Close()
	if _, e = p.Wrap(c, ctx, dek); e == nil {
		t.Fatal("revoked capability still works")
	}
}
