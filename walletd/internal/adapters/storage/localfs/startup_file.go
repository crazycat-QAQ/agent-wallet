//go:build linux || darwin

package localfs

import (
	"context"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// ReadStartupFile reads bounded, PUBLIC installer input. Every path component
// is opened without following symlinks and checked for ownership/write access
// and ACLs. It is not a secret-file/password loading API.
func ReadStartupFile(ctx context.Context, path string, limit int) ([]byte, error) {
	return readStartupFile(ctx, path, limit, false)
}

// ReadPrivateStartupFile additionally requires owner-only permissions, checked
// on the opened descriptor before reading any TLS private material.
func ReadPrivateStartupFile(ctx context.Context, path string, limit int) ([]byte, error) {
	return readStartupFile(ctx, path, limit, true)
}
func readStartupFile(ctx context.Context, path string, limit int, private bool) ([]byte, error) {
	if limit < 1 || limit > 1<<20 {
		return nil, domaincore.ErrInvalidArgument
	}
	f, err := openTrustedFile(ctx, path, private)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, domaincore.ErrStorageUnavailable
	}
	if info.Size() > int64(limit) {
		return nil, domaincore.ErrUnsafeDataDirectory
	}
	data, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if err != nil || len(data) > limit {
		clear(data)
		return nil, domaincore.ErrStorageUnavailable
	}
	if err = ctx.Err(); err != nil {
		clear(data)
		return nil, err
	}
	return data, nil
}

// openTrustedFile checks the path and the same descriptor later consumed.
func openTrustedFile(ctx context.Context, path string, private bool) (*os.File, error) {
	if ctx == nil || !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" || strings.ContainsRune(path, 0) {
		return nil, domaincore.ErrInvalidArgument
	}
	if os.Getuid() != os.Geteuid() {
		return nil, domaincore.ErrIsolationRequired
	}
	fd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, domaincore.ErrStorageUnavailable
	}
	defer func() { _ = unix.Close(fd) }()
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	for _, part := range parts[:len(parts)-1] {
		if err = ctx.Err(); err != nil {
			return nil, err
		}
		if err = checkDirectory(fd, false); err != nil {
			return nil, err
		}
		next, e := unix.Openat(fd, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if e != nil {
			return nil, pathError(e)
		}
		_ = unix.Close(fd)
		fd = next
	}
	if err = checkDirectory(fd, false); err != nil {
		return nil, err
	}
	fileFD, err := unix.Openat(fd, parts[len(parts)-1], unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, pathError(err)
	}
	f := os.NewFile(uintptr(fileFD), "walletd-startup-input")
	ok := false
	defer func() {
		if !ok {
			_ = f.Close()
		}
	}()
	var st unix.Stat_t
	if unix.Fstat(fileFD, &st) != nil {
		return nil, domaincore.ErrStorageUnavailable
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 || st.Uid != 0 && st.Uid != uint32(os.Geteuid()) || st.Mode&07022 != 0 || private && st.Mode&0077 != 0 {
		return nil, domaincore.ErrUnsafeDataDirectory
	}
	if err = checkACL(fileFD, false); err != nil {
		return nil, err
	}
	ok = true
	return f, nil
}
