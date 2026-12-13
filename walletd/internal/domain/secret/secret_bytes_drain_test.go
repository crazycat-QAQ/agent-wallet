package secret

import (
	"bytes"
	"errors"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"runtime"
	"testing"
)

func assertSecretCleared(t *testing.T, key SecretBytes, want bool) {
	t.Helper()
	select {
	case <-key.Cleared():
		if !want {
			t.Fatal("buffer reported cleared before its borrow finished")
		}
	default:
		if want {
			t.Fatal("physically cleared buffer did not signal completion")
		}
	}
}

func TestSecretBytesClearedTracksPhysicalErasure(t *testing.T) {
	assertSecretCleared(t, SecretBytes{}, true)
	key, err := NewSecretBytes([]byte("owned-buffer-drain-canary"))
	if err != nil {
		t.Fatal(err)
	}
	copy := key
	if copy.Cleared() != key.Cleared() {
		t.Fatal("value copies do not share the completion signal")
	}
	assertSecretCleared(t, key, false)
	if err = key.Use(func([]byte) error { return nil }); err != nil {
		t.Fatal(err)
	}
	assertSecretCleared(t, key, false)
	entered, resume := make(chan struct{}), make(chan struct{})
	finished := make(chan error, 1)
	var owned []byte // Test-only alias, inspected only after the callback exits.
	go func() {
		finished <- key.Use(func(raw []byte) error {
			owned = raw
			close(entered)
			<-resume
			return nil
		})
	}()
	<-entered
	copy.Destroy()
	copy.Destroy()
	if key.Len() != 0 {
		t.Fatal("Destroy failed to revoke the value immediately")
	}
	assertSecretCleared(t, key, false)
	close(resume)
	if err = <-finished; !errors.Is(err, domaincore.ErrSecretDestroyed) {
		t.Fatal("revoked Use did not return the safe destroyed error")
	}
	assertSecretCleared(t, key, true)
	if !bytes.Equal(owned, make([]byte, len(owned))) {
		t.Fatal("completion signaled before the owned buffer was erased")
	}
	key.Destroy()
}

func TestSecretBytesClearedOnAbnormalOrReentrantExit(t *testing.T) {
	for _, mode := range []string{"panic", "goexit", "reentrant-destroy"} {
		t.Run(mode, func(t *testing.T) {
			key, err := NewSecretBytes([]byte("abnormal-drain-canary"))
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan struct{})
			var owned []byte
			go func() {
				defer close(done)
				defer func() { _ = recover() }()
				_ = key.Use(func(raw []byte) error {
					owned = raw
					switch mode {
					case "panic":
						panic("test callback interruption")
					case "goexit":
						runtime.Goexit()
					default:
						key.Destroy()
						assertSecretCleared(t, key, false)
					}
					return nil
				})
			}()
			<-done
			assertSecretCleared(t, key, true)
			if !bytes.Equal(owned, make([]byte, len(owned))) {
				t.Fatal("abnormal exit signaled completion before erasure")
			}
		})
	}
}
