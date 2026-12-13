//go:build darwin

package localfs

import "golang.org/x/sys/unix"

func renameSnapshot(fd int, from, to string) error {
	return unix.RenameatxNp(fd, from, fd, to, unix.RENAME_EXCL)
}
