//go:build linux || darwin

package localfs

import (
	"context"
	"errors"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"golang.org/x/sys/unix"
)

// A one-way marker outside the SQLite image survives replacing that image.
// Existence alone blocks authority, including after a crash during creation.
const authorityBlockFile = "authority-recovery.blocked"

func (d *Directory) AuthorityBlocked(ctx context.Context, declare bool) (bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if e := d.verify(ctx); e != nil {
		return false, e
	}
	if declare {
		fd, e := unix.Openat(d.fd, authorityBlockFile, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
		if e == nil {
			syncErr := unix.Fsync(fd)
			closeErr := unix.Close(fd)
			if syncErr != nil || closeErr != nil {
				return true, core.ErrStorageFailure
			}
		} else if !errors.Is(e, unix.EEXIST) {
			return false, pathError(e)
		}
		if e = unix.Fsync(d.fd); e != nil {
			return true, core.ErrStorageFailure
		}
	}
	var st unix.Stat_t
	e := unix.Fstatat(d.fd, authorityBlockFile, &st, unix.AT_SYMLINK_NOFOLLOW)
	if errors.Is(e, unix.ENOENT) {
		return false, nil
	}
	if e != nil {
		return false, pathError(e)
	}
	d.authorityBlocked = true
	return true, nil
}
