//go:build linux

package localfs

import (
	"context"
	"encoding/binary"
	"testing"

	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"golang.org/x/sys/unix"
)

func TestLinuxFilesystemAllowlist(t *testing.T) {
	for _, kind := range []int64{unix.EXT4_SUPER_MAGIC, unix.XFS_SUPER_MAGIC, unix.BTRFS_SUPER_MAGIC} {
		assertError(t, validateFilesystem(kind, false), nil)
	}
	for _, kind := range []int64{unix.TMPFS_MAGIC, unix.OVERLAYFS_SUPER_MAGIC} {
		assertError(t, validateFilesystem(kind, true), nil)
		assertError(t, validateFilesystem(kind, false), domaincore.ErrUnsupportedFilesystem)
	}
	for _, kind := range []int64{unix.NFS_SUPER_MAGIC, unix.CIFS_SUPER_MAGIC, unix.FUSE_SUPER_MAGIC, -1} {
		assertError(t, validateFilesystem(kind, true), domaincore.ErrUnsupportedFilesystem)
	}
}

func TestLinuxDefaultACLIsRejected(t *testing.T) {
	opts := options(t)
	d := acquire(t, opts)
	// POSIX ACL xattr v2 with default owner/group/other entries; default ACLs can
	// change permissions inherited by files created after this check.
	b := make([]byte, 4+3*8)
	le := binary.LittleEndian
	le.PutUint32(b[:4], 2)
	for i, tag := range []uint16{1, 4, 32} {
		entry := b[4+8*i:]
		le.PutUint16(entry[:2], tag)
		le.PutUint16(entry[2:4], 7)
		le.PutUint32(entry[4:8], 0xffffffff)
	}
	if err := unix.Fsetxattr(d.fd, "system.posix_acl_default", b, 0); err != nil {
		t.Fatal(err)
	}
	assertError(t, d.Verify(context.Background()), domaincore.ErrUnsafeDataDirectory)
}
