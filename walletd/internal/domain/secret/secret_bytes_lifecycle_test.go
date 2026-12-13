package secret_test

import (
	"bytes"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"runtime"
	"testing"
	"time"
)

func TestSecretBytesGoexitRevokesAliasesAndClearsBorrow(t *testing.T) {
	s, err := secretmodel.NewSecretBytes([]byte("GOEXIT-SECRET-CANARY"))
	wantError(t, err, nil)
	defer s.Destroy()
	alias := s
	var held []byte // Test-only observation after the callback has unwound.
	returned := false
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = alias.Use(func(raw []byte) error {
			held = raw
			runtime.Goexit()
			return nil
		})
		returned = true
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Goexit borrow did not unwind")
	}
	if returned || len(held) == 0 || !bytes.Equal(held, make([]byte, len(held))) {
		t.Fatal("Goexit returned normally or retained borrowed bytes")
	}
	if s.Len() != 0 || alias.Len() != 0 {
		t.Fatal("Goexit left a live alias")
	}
	wantError(t, s.Use(func([]byte) error { t.Fatal("revoked borrow ran"); return nil }), domaincore.ErrSecretDestroyed)
}
