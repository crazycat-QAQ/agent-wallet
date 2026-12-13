//go:build linux || darwin

package local

import (
	"errors"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/localfs"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"golang.org/x/sys/unix"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type socketDirectory struct {
	fd   int
	path string
	dev  uint64
	ino  uint64
	mode uint32
	gid  uint32
}
type socketNode struct {
	name string
	dev  uint64
	ino  uint64
}

func walkSocketDirectory(path string, create bool, mode, gid uint32) (int, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return -1, core.ErrUnsafeDataDirectory
	}
	fd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, core.ErrUnsafeDataDirectory
	}
	ok := false
	defer func() {
		if !ok {
			_ = unix.Close(fd)
		}
	}()
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	for i, name := range parts {
		made := false
		next, e := unix.Openat(fd, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if errors.Is(e, unix.ENOENT) && create && i == len(parts)-1 {
			if e = unix.Mkdirat(fd, name, 0700); e != nil {
				return -1, core.ErrUnsafeDataDirectory
			}
			next, e = unix.Openat(fd, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
			made = true
		}
		if e != nil {
			return -1, core.ErrUnsafeDataDirectory
		}
		_ = unix.Close(fd)
		fd = next
		if made {
			if unix.Fchown(fd, -1, int(gid)) != nil || unix.Fchmod(fd, mode) != nil {
				return -1, core.ErrUnsafeDataDirectory
			}
		}
		var st unix.Stat_t
		if unix.Fstat(fd, &st) != nil {
			return -1, core.ErrUnsafeDataDirectory
		}
		if i == len(parts)-1 {
			if st.Uid != uint32(os.Geteuid()) || mode != 0700 && st.Gid != gid || uint32(st.Mode)&07777 != mode {
				return -1, core.ErrUnsafeDataDirectory
			}
		} else if st.Uid != 0 && st.Uid != uint32(os.Geteuid()) || uint32(st.Mode)&0022 != 0 && !(st.Uid == 0 && uint32(st.Mode)&unix.S_ISVTX != 0) {
			return -1, core.ErrUnsafeDataDirectory
		}
		if e = localfs.CheckAccessACL(fd, true); e != nil {
			return -1, e
		}
	}
	ok = true
	return fd, nil
}

func openSocketDirectory(path string, mode, gid uint32) (*socketDirectory, error) {
	fd, e := walkSocketDirectory(path, true, mode, gid)
	if e != nil {
		return nil, e
	}
	if e = unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); e != nil {
		_ = unix.Close(fd)
		return nil, core.ErrDataDirectoryInUse
	}
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil {
		_ = unix.Close(fd)
		return nil, core.ErrUnsafeDataDirectory
	}
	return &socketDirectory{fd: fd, path: path, dev: uint64(st.Dev), ino: st.Ino, mode: mode, gid: gid}, nil
}
func (d *socketDirectory) verify() error {
	fd, e := walkSocketDirectory(d.path, false, d.mode, d.gid)
	if e != nil {
		return e
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || uint64(st.Dev) != d.dev || st.Ino != d.ino {
		return core.ErrUnsafeDataDirectory
	}
	return nil
}
func (d *socketDirectory) stat(name string) (unix.Stat_t, error) {
	var st unix.Stat_t
	e := unix.Fstatat(d.fd, name, &st, unix.AT_SYMLINK_NOFOLLOW)
	return st, e
}
func (d *socketDirectory) remove(n socketNode) error {
	st, e := d.stat(n.name)
	if errors.Is(e, unix.ENOENT) {
		return nil
	}
	if e != nil || st.Mode&unix.S_IFMT != unix.S_IFSOCK || uint64(st.Dev) != n.dev || st.Ino != n.ino || st.Uid != uint32(os.Geteuid()) {
		return core.ErrUnsafeDataDirectory
	}
	if unix.Unlinkat(d.fd, n.name, 0) != nil {
		return core.ErrUnsafeDataDirectory
	}
	return nil
}
func (d *socketDirectory) listen(name string, mode uint32) (*net.UnixListener, socketNode, error) {
	var zero socketNode
	if e := d.verify(); e != nil {
		return nil, zero, e
	}
	path := filepath.Join(d.path, name)
	st, e := d.stat(name)
	if e == nil {
		if st.Mode&unix.S_IFMT != unix.S_IFSOCK || st.Uid != uint32(os.Geteuid()) || uint32(st.Mode)&07777 != mode || d.mode != 0700 && st.Gid != d.gid || st.Nlink != 1 {
			return nil, zero, core.ErrUnsafeDataDirectory
		}
		c, err := net.DialTimeout("unix", path, 200*time.Millisecond)
		if err == nil {
			c.Close()
			return nil, zero, core.ErrDataDirectoryInUse
		}
		if !errors.Is(err, unix.ECONNREFUSED) {
			return nil, zero, core.ErrDataDirectoryInUse
		}
		if e = d.remove(socketNode{name, uint64(st.Dev), st.Ino}); e != nil {
			return nil, zero, e
		}
	} else if !errors.Is(e, unix.ENOENT) {
		return nil, zero, core.ErrUnsafeDataDirectory
	}
	l, e := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if e != nil {
		return nil, zero, core.ErrStorageUnavailable
	}
	l.SetUnlinkOnClose(false)
	st, e = d.stat(name)
	if e != nil {
		l.Close()
		return nil, zero, core.ErrUnsafeDataDirectory
	}
	n := socketNode{name, uint64(st.Dev), st.Ino}
	fail := func() (*net.UnixListener, socketNode, error) {
		l.Close()
		_ = d.remove(n)
		return nil, zero, core.ErrUnsafeDataDirectory
	}
	if st.Mode&unix.S_IFMT != unix.S_IFSOCK || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 || d.verify() != nil {
		return fail()
	}
	if unix.Fchownat(d.fd, name, -1, int(d.gid), unix.AT_SYMLINK_NOFOLLOW) != nil || chmodSocket(d.fd, n, mode) != nil {
		return fail()
	}
	st, e = d.stat(name)
	if e != nil || st.Ino != n.ino || uint64(st.Dev) != n.dev || uint32(st.Mode)&07777 != mode || st.Gid != d.gid {
		return fail()
	}
	return l, n, nil
}
func (d *socketDirectory) close() {
	if d != nil && d.fd >= 0 {
		_ = unix.Close(d.fd)
		d.fd = -1
	}
}
