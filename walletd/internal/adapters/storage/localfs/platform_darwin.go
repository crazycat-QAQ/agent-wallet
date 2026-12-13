//go:build darwin

package localfs

import (
	"encoding/binary"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"golang.org/x/sys/unix"
	"unsafe"
)

type devID = int32

func checkFilesystem(fd int, development bool) error {
	var st unix.Statfs_t
	if unix.Fstatfs(fd, &st) != nil {
		return domaincore.ErrStorageUnavailable
	}
	return validateFilesystem(unix.ByteSliceToString(st.Fstypename[:]), st.Flags&unix.MNT_LOCAL != 0)
}

func validateFilesystem(kind string, local bool) error {
	if local && (kind == "apfs" || kind == "hfs") {
		return nil
	}
	return domaincore.ErrUnsupportedFilesystem
}

func checkACL(fd int, _ bool) error {
	// Darwin ACLs can grant access despite mode 0700. Retrieve ACL metadata by
	// descriptor, without invoking a command or enabling CGO. Layout comes from
	// Apple's sys/attr.h and sys/kauth.h; both supported Darwin targets are LE.
	attrs := unix.Attrlist{Bitmapcount: unix.ATTR_BIT_MAP_COUNT, Commonattr: unix.ATTR_CMN_EXTENDED_SECURITY}
	var buffer [4096]byte // kauth permits at most 128 entries of 24 bytes each.
	_, _, errno := unix.Syscall6(unix.SYS_FGETATTRLIST, uintptr(fd),
		uintptr(unsafe.Pointer(&attrs)), uintptr(unsafe.Pointer(&buffer[0])), uintptr(len(buffer)), 0, 0)
	if errno != 0 {
		return domaincore.ErrUnsafeDataDirectory
	}
	return validateACLBuffer(buffer[:])
}

func validateACLBuffer(buffer []byte) error {
	bad := domaincore.ErrUnsafeDataDirectory
	if len(buffer) < 12 {
		return bad
	}
	le := binary.LittleEndian
	total := int64(le.Uint32(buffer[:4]))
	offset := 4 + int64(int32(le.Uint32(buffer[4:8])))
	size := int64(le.Uint32(buffer[8:12]))
	if total < 12 || total > int64(len(buffer)) || offset < 12 || offset+size > total {
		return bad
	}
	if size == 0 {
		return nil
	}
	data := buffer[offset : offset+size]
	if len(data) < 44 || le.Uint32(data[:4]) != 0x012cc16d {
		return bad
	}
	count := le.Uint32(data[36:40])
	if count == 0xffffffff { // KAUTH_FILESEC_NOACL
		return nil
	}
	if count > 128 || int64(44+24*count) > size {
		return bad
	}
	for i := uint32(0); i < count; i++ {
		flags := le.Uint32(data[44+24*i+16 : 44+24*i+20])
		if flags&0xf != 2 { // Only deny entries can never expand POSIX access.
			return bad
		}
	}
	return nil
}
