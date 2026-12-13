//go:build linux || darwin

package localfs

// CheckAccessACL is shared by the Unix Socket adapter. It only checks a pinned
// descriptor for access grants that could bypass its POSIX permission bits.
func CheckAccessACL(fd int, directory bool) error { return checkACL(fd, directory) }
