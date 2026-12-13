//go:build darwin

package localfs

import (
	"context"
	"encoding/binary"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"os/exec"
	"testing"
)

func TestDarwinACLGrantIsRejected(t *testing.T) {
	opts := options(t)
	d := acquire(t, opts)
	// Test-only fixture setup; production inspection never spawns commands.
	cmd := exec.Command("/bin/chmod", "+a", "everyone allow read,write,execute", opts.Path)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("ACL fixture: %v %s", err, out)
	}
	assertError(t, d.Verify(context.Background()), domaincore.ErrUnsafeDataDirectory)
	_ = d.Close()
	_, err := Acquire(context.Background(), opts)
	assertError(t, err, domaincore.ErrUnsafeDataDirectory)
}

func TestDarwinACLBufferAndFilesystem(t *testing.T) {
	for _, kind := range []string{"apfs", "hfs"} {
		assertError(t, validateFilesystem(kind, true), nil)
		assertError(t, validateFilesystem(kind, false), domaincore.ErrUnsupportedFilesystem)
	}
	for _, kind := range []string{"nfs", "smbfs", "osxfuse", "unknown"} {
		assertError(t, validateFilesystem(kind, true), domaincore.ErrUnsupportedFilesystem)
	}
	assertError(t, validateACLBuffer(nil), domaincore.ErrUnsafeDataDirectory)
	b := make([]byte, 80)
	le := binary.LittleEndian
	le.PutUint32(b[:4], 80)
	le.PutUint32(b[4:8], 8)
	le.PutUint32(b[8:12], 68)
	le.PutUint32(b[12:16], 0x012cc16d)
	le.PutUint32(b[48:52], 1)
	le.PutUint32(b[72:76], 2) // Deny-only ACL, as on a standard macOS home directory.
	assertError(t, validateACLBuffer(b), nil)
	le.PutUint32(b[72:76], 1)
	assertError(t, validateACLBuffer(b), domaincore.ErrUnsafeDataDirectory)
	le.PutUint32(b[72:76], 2)
	le.PutUint32(b[48:52], 129)
	assertError(t, validateACLBuffer(b), domaincore.ErrUnsafeDataDirectory)
	le.PutUint32(b[48:52], 1)
	le.PutUint32(b[4:8], 0xffffffff)
	assertError(t, validateACLBuffer(b), domaincore.ErrUnsafeDataDirectory)
}

func FuzzDarwinACLBuffer(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{12, 0, 0, 0, 8, 0, 0, 0, 0, 0, 0, 0})
	f.Fuzz(func(t *testing.T, data []byte) {
		if err := validateACLBuffer(data); err != nil && err != domaincore.ErrUnsafeDataDirectory {
			t.Fatal("unexpected error category")
		}
	})
}
