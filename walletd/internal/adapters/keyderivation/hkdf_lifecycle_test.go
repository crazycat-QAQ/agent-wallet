package keyderivation

import (
	"bytes"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"runtime"
	"testing"
	"time"
)

func TestDerivationGoexitRevokesBorrowedSource(t *testing.T) {
	key := testKey(t, secretmodel.DataKeyBytes)
	var held []byte
	returned := false
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = deriveWith(key, testContext(), secretmodel.PurposeSeed, func(raw []byte, _ string) ([]byte, error) {
			held = raw
			runtime.Goexit()
			return nil, nil
		})
		returned = true
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("derivation Goexit did not unwind")
	}
	if returned || len(held) != secretmodel.DataKeyBytes || !bytes.Equal(held, make([]byte, len(held))) {
		t.Fatal("Goexit returned normally or retained borrowed source")
	}
	assertError(t, key.Use(func([]byte) error { t.Fatal("revoked derivation source was borrowed"); return nil }), domaincore.ErrSecretDestroyed)
}
