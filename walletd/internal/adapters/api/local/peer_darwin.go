//go:build darwin

package local

import (
	"golang.org/x/sys/unix"
	"net"
)

func chmodSocket(dirfd int, n socketNode, mode uint32) error {
	return unix.Fchmodat(dirfd, n.name, mode, unix.AT_SYMLINK_NOFOLLOW)
}

func peerUID(c *net.UnixConn) (uid uint32, err error) {
	raw, e := c.SyscallConn()
	if e != nil {
		return 0, e
	}
	var controlErr error
	err = raw.Control(func(fd uintptr) {
		v, e := unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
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
