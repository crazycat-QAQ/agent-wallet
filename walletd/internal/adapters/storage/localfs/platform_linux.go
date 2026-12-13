//go:build linux

package localfs

import (
	"errors"

	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"golang.org/x/sys/unix"
)

type devID = uint64

func checkFilesystem(fd int, development bool) error {
	var st unix.Statfs_t
	if unix.Fstatfs(fd, &st) != nil {
		return domaincore.ErrStorageUnavailable
	}
	return validateFilesystem(int64(st.Type), development)
}

func validateFilesystem(kind int64, development bool) error {
	switch kind {
	case unix.EXT4_SUPER_MAGIC, unix.XFS_SUPER_MAGIC, unix.BTRFS_SUPER_MAGIC:
		return nil
	case unix.TMPFS_MAGIC, unix.OVERLAYFS_SUPER_MAGIC:
		if development {
			return nil
		}
	}
	// No network/FUSE/unknown filesystem is silently accepted. Additional local
	// filesystems need an explicit durability and locking evaluation first.
	return domaincore.ErrUnsupportedFilesystem
}

func checkACL(fd int, directory bool) error {
	names := []string{"system.posix_acl_access"}
	if directory {
		names = append(names, "system.posix_acl_default")
	}
	for _, name := range names {
		n, err := unix.Fgetxattr(fd, name, nil)
		if errors.Is(err, unix.ENODATA) || errors.Is(err, unix.EOPNOTSUPP) {
			continue
		}
		if err != nil || n != 0 {
			return domaincore.ErrUnsafeDataDirectory
		}
	}
	return nil
}
