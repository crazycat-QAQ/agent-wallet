package entropy

import (
	"bytes"
	"errors"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"io"
	"strings"
	"sync"
	"testing"
)

func TestExactReadPreservesSuccessAndSliceBoundary(t *testing.T) {
	storage := bytes.Repeat([]byte{0x7f}, 10)
	calls := 0
	n, err := readExact(storage[2:8], func(p []byte) (int, error) { calls++; copy(p, []byte("random")); return len(p), nil })
	if err != nil || n != 6 || calls != 1 || string(storage[2:8]) != "random" || !bytes.Equal(storage[:2], []byte{0x7f, 0x7f}) || !bytes.Equal(storage[8:], []byte{0x7f, 0x7f}) {
		t.Fatal("full read or slice boundary violated")
	}
}

func TestReturnedFailuresClearAllBytesAndHideSourceError(t *testing.T) {
	for _, tc := range []struct {
		name string
		n    int
		err  error
	}{
		{"short", 3, nil}, {"no-progress", 0, nil}, {"eof", 0, io.EOF},
		{"partial-error", 3, errors.New("SECRET-CANARY-source")},
		{"full-with-error", 8, errors.New("SECRET-CANARY-source")},
		{"negative-count", -1, nil}, {"oversized-count", 9, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := bytes.Repeat([]byte{0xff}, 8)
			calls := 0
			n, err := readExact(p, func(b []byte) (int, error) { calls++; copy(b, "secret"); return tc.n, tc.err })
			if n != 0 || !errors.Is(err, domaincore.ErrEntropyFailure) || calls != 1 {
				t.Fatalf("failure contract: n=%d err=%v calls=%d", n, err, calls)
			}
			if !bytes.Equal(p, make([]byte, len(p))) {
				t.Fatal("failed read left usable partial/stale bytes")
			}
			if strings.Contains(err.Error(), "CANARY") || errors.Unwrap(err) != nil {
				t.Fatal("raw random-source error escaped")
			}
		})
	}
}

func TestReadBoundsAndPanicCleanup(t *testing.T) {
	called := false
	read := func(p []byte) (int, error) { called = true; return len(p), nil }
	for _, empty := range [][]byte{nil, {}} {
		n, err := readExact(empty, read)
		if n != 0 || err != nil || called {
			t.Fatal("empty read touched source")
		}
	}
	p := bytes.Repeat([]byte{0xff}, secretmodel.MaxSecretBytes+1)
	n, err := readExact(p, read)
	if n != 0 || !errors.Is(err, domaincore.ErrInvalidArgument) || called || !bytes.Equal(p, make([]byte, len(p))) {
		t.Fatal("oversized request was not rejected/cleared")
	}
	p = []byte("canary")
	n, err = readExact(p, nil)
	if n != 0 || !errors.Is(err, domaincore.ErrEntropyFailure) || !bytes.Equal(p, make([]byte, len(p))) {
		t.Fatal("missing source accepted")
	}
	p = []byte("canary")
	func() {
		defer func() {
			if recover() != "fault" {
				t.Fatal("source panic was hidden or changed")
			}
		}()
		_, _ = readExact(p, func([]byte) (int, error) { panic("fault") })
		t.Fatal("panic swallowed")
	}()
	if !bytes.Equal(p, make([]byte, len(p))) {
		t.Fatal("panic left partial output")
	}
	if !domaincore.ErrEntropyFailure.Valid() || domaincore.ErrEntropyFailure.Error() != "ENTROPY_FAILURE" || domaincore.ErrorCode(domaincore.ErrEntropyFailure).Valid() {
		t.Fatal("entropy error changed persisted operation vocabulary")
	}
}

func TestSystemConcurrentReads(t *testing.T) {
	var source System
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for _, size := range []int{secretmodel.DataKeyBytes, secretmodel.PasswordSaltBytes, secretmodel.EnvelopeNonceBytes} {
				p := make([]byte, size)
				n, err := source.Read(p)
				clear(p)
				if err != nil || n != size {
					t.Error("system CSPRNG did not fill request")
				}
			}
		}()
	}
	wg.Wait()
}
