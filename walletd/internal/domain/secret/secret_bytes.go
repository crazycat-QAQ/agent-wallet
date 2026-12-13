package secret

import (
	"bytes"
	"fmt"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"log/slog"
	"sync"
)

const MaxSecretBytes = 16 << 20

const redactedSecret = "[REDACTED SECRET]"

// SecretBytes owns a copy of plaintext. Copies of this value share destruction
// state. Use is a synchronous borrow for trusted crypto code: never retain,
// append, log or concurrently access the borrowed slice. Go cannot prevent a
// callback from copying it; this is not a same-process security boundary.
type SecretBytes struct{ state *secretBuffer }

type secretBuffer struct {
	mu              sync.Mutex
	data            []byte
	cleared         chan struct{}
	busy, destroyed bool
}

var emptySecretCleared = func() <-chan struct{} {
	done := make(chan struct{})
	close(done)
	return done
}()

// NewSecretBytes copies input; the caller still owns and must clear its input.
func NewSecretBytes(input []byte) (SecretBytes, error) {
	if len(input) == 0 || len(input) > MaxSecretBytes {
		return SecretBytes{}, domaincore.ErrInvalidArgument
	}
	return SecretBytes{state: &secretBuffer{data: bytes.Clone(input), cleared: make(chan struct{})}}, nil
}

// Cleared closes only after this value's owned buffer has been erased, including
// an active Use callback unwinding. Destroy/Len alone indicate logical revocation.
// Copies share this signal; the zero value is already cleared. This says nothing
// about caller, library, stack or OS copies. Never wait from inside this value's
// Use callback: that callback must exit before physical clearing can finish.
func (s SecretBytes) Cleared() <-chan struct{} {
	if s.state == nil {
		return emptySecretCleared
	}
	return s.state.cleared
}

func (b *secretBuffer) clearLocked() {
	if b.data != nil {
		clear(b.data)
		b.data = nil
		close(b.cleared)
	}
}

func (s SecretBytes) Len() int {
	if s.state == nil {
		return 0
	}
	b := s.state
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.destroyed {
		return 0
	}
	return len(b.data)
}

func (s SecretBytes) Use(fn func([]byte) error) (err error) {
	if s.state == nil {
		return domaincore.ErrSecretDestroyed
	}
	b := s.state
	b.mu.Lock()
	if b.destroyed {
		b.mu.Unlock()
		return domaincore.ErrSecretDestroyed
	}
	if fn == nil {
		b.mu.Unlock()
		return domaincore.ErrInvalidArgument
	}
	if b.busy {
		b.mu.Unlock()
		return domaincore.ErrSecretInUse
	}
	b.busy = true
	data := b.data[:len(b.data):len(b.data)]
	b.mu.Unlock()
	finished := false
	defer func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		if !finished {
			b.destroyed = true
		} // Panic/Goexit also invalidates the buffer.
		b.busy = false
		if b.destroyed {
			b.clearLocked()
			if err == nil {
				err = domaincore.ErrSecretDestroyed
			}
		}
	}()
	err = fn(data)
	finished = true
	return err // Trusted callback errors must themselves be safe to expose.
}

// Destroy revokes new borrows immediately. If a borrow is active, it clears the
// buffer when that callback exits, avoiding races or reentrant deadlock. It
// cannot cancel callback code or guarantee erasure of GC/stack/OS copies.
func (s SecretBytes) Destroy() {
	if s.state == nil {
		return
	}
	b := s.state
	b.mu.Lock()
	defer b.mu.Unlock()
	b.destroyed = true
	if !b.busy {
		b.clearLocked()
	}
}

func (SecretBytes) String() string { return redactedSecret }

func (SecretBytes) GoString() string { return redactedSecret }

func (SecretBytes) Format(s fmt.State, _ rune) { _, _ = s.Write([]byte(redactedSecret)) }

func (SecretBytes) LogValue() slog.Value { return slog.StringValue(redactedSecret) }

func (SecretBytes) MarshalJSON() ([]byte, error) { return nil, domaincore.ErrSecretEncoding }

func (SecretBytes) MarshalText() ([]byte, error) { return nil, domaincore.ErrSecretEncoding }

func (SecretBytes) MarshalBinary() ([]byte, error) { return nil, domaincore.ErrSecretEncoding }

func (SecretBytes) GobEncode() ([]byte, error) { return nil, domaincore.ErrSecretEncoding }

func (*SecretBytes) UnmarshalJSON([]byte) error { return domaincore.ErrSecretEncoding }

func (*SecretBytes) UnmarshalText([]byte) error { return domaincore.ErrSecretEncoding }

func (*SecretBytes) UnmarshalBinary([]byte) error { return domaincore.ErrSecretEncoding }

func (*SecretBytes) GobDecode([]byte) error { return domaincore.ErrSecretEncoding }
