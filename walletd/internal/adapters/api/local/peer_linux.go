//go:build linux

package local

import (
	"golang.org/x/sys/unix"
	"net"
	"strconv"
)

// O_PATH pins the filesystem socket inode. chmod through the proc descriptor
// works on pre-fchmodat2 kernels without following a replaceable socket name.
func chmodSocket(dirfd int, n socketNode, mode uint32) error {
	fd, e := unix.Openat(dirfd, n.name, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return e
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if e = unix.Fstat(fd, &st); e != nil {
		return e
	}
	if st.Mode&unix.S_IFMT != unix.S_IFSOCK || uint64(st.Dev) != n.dev || st.Ino != n.ino {
		return unix.EINVAL
	}
	return unix.Chmod("/proc/self/fd/"+strconv.Itoa(fd), mode)
}

func peerUID(c *net.UnixConn) (uid uint32, err error) {
	raw, e := c.SyscallConn()
	if e != nil {
		return 0, e
	}
	var controlErr error
	err = raw.Control(func(fd uintptr) {
		v, e := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
		controlErr = e
		if e == nil {
			uid = v.Uid
		}
	})
	if err != nil {
		return 0, err
	}
	return uid, controlErr
}
