//go:build linux || darwin

// Package localfs protects the local instance directory before SQLite is opened.
// It provides filesystem checks and an advisory process lock, not database access.
package localfs

import (
	"context"
	"errors"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"golang.org/x/sys/unix"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

const DatabaseFileName = "walletd.db"

// Options is adapter configuration, not client-controlled request data. Production
// configuration must identify the actual unprivileged AI account. Its lack of
// sudo/equivalent rights is a deployment prerequisite.
type Options struct {
	Path            string
	DevelopmentMode bool
	AIUID           *uint32
	ExistingOnly    bool // run must never create an instance directory or database.
}

// Directory owns a CLOEXEC directory descriptor with an exclusive flock. Keep it
// alive until ALL database connections/workers are closed; then call Close.
// Lock the directory inode itself so deleting a lock file cannot bypass the lock.
// This is advisory exclusion for cooperating walletd processes. A process running
// under the same UID can modify permissions/files; development does not isolate it.
type Directory struct {
	mu               sync.Mutex
	fd               int
	held             bool
	path             string
	development      bool
	existingOnly     bool
	authorityBlocked bool
	databasePinned   bool
	databaseDev      devID
	databaseIno      uint64
}

// Acquire creates only the final directory (0700) unless ExistingOnly is set;
// its parents must exist. It
// never chmods/chowns existing data, follows symlinks or creates database files.
// Rejected attempts can leave a newly created empty 0700 directory for safe retry.
func Acquire(ctx context.Context, opts Options) (*Directory, error) {
	return acquireDirectoryLease(ctx, opts, !opts.ExistingOnly)
}

// A disaster declaration must be durable even when the final directory was
// lost. ExistingOnly continues to forbid creating a database during run.
func AcquireForAuthorityLoss(ctx context.Context, opts Options) (*Directory, error) {
	return acquireDirectoryLease(ctx, opts, true)
}
func acquireDirectoryLease(ctx context.Context, opts Options, createDirectory bool) (*Directory, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := validateIdentity(opts, os.Getuid(), os.Geteuid()); err != nil {
		return nil, err
	}
	fd, err := openDirectory(ctx, opts.Path, createDirectory, opts.DevelopmentMode)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			_ = unix.Close(fd)
		}
	}()
	if err := checkFilesystem(fd, opts.DevelopmentMode); err != nil {
		return nil, err
	}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		if errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EAGAIN) {
			return nil, domaincore.ErrDataDirectoryInUse
		}
		return nil, domaincore.ErrStorageUnavailable
	}
	d := &Directory{fd: fd, held: true, path: opts.Path, development: opts.DevelopmentMode, existingOnly: opts.ExistingOnly}
	if err := d.verify(ctx); err != nil {
		return nil, err
	}
	if opts.DevelopmentMode {
		slog.Warn("walletd storage uses development mode; same-user secret isolation is unavailable", "mode", "development")
	}
	ok = true
	return d, nil
}

func validateIdentity(opts Options, uid, euid int) error {
	if uid < 0 || uid != euid {
		return domaincore.ErrIsolationRequired
	}
	if !opts.DevelopmentMode && (euid == 0 || opts.AIUID == nil || *opts.AIUID == 0 || uint32(euid) == *opts.AIUID) {
		return domaincore.ErrIsolationRequired
	}
	return nil
}

// DevelopmentMode is available for future readiness reporting. A successful
// development acquisition is not a production isolation check.
func (d *Directory) DevelopmentMode() bool { return d.development }

// DatabasePath revalidates the live directory before exposing the fixed filename
// to the SQLite adapter. It must not be cached beyond the Directory lifetime.
// Also restrict permissions on SQLite-created sidecar files.
func (d *Directory) DatabasePath(ctx context.Context) (string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.verify(ctx); err != nil {
		return "", err
	}
	return filepath.Join(d.path, DatabaseFileName), nil
}

// PrepareDatabaseFile creates the fixed main file at 0600 BEFORE SQLite can open
// it, or requires an existing nonempty file in ExistingOnly mode. SQLite's Unix
// VFS derives WAL/journal/SHM modes from this file's mode. No
// process-wide umask is changed. Existing files are never chmodded or truncated.
// The inode is pinned so later reconnects cannot silently create/accept a new DB.
func (d *Directory) PrepareDatabaseFile(ctx context.Context) (string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.verify(ctx); err != nil {
		return "", err
	}
	var fd int
	var err error
	created := false
	if d.existingOnly {
		fd, err = unix.Openat(d.fd, DatabaseFileName, unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	} else {
		fd, err = unix.Openat(d.fd, DatabaseFileName, unix.O_RDWR|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
		created = err == nil
		if errors.Is(err, unix.EEXIST) {
			fd, err = unix.Openat(d.fd, DatabaseFileName, unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
		}
	}
	if err != nil {
		return "", pathError(err)
	}
	defer unix.Close(fd)
	if created {
		if unix.Fchmod(fd, 0600) != nil || unix.Fsync(fd) != nil || unix.Fsync(d.fd) != nil {
			return "", domaincore.ErrStorageFailure
		}
	}
	var st, dirStat unix.Stat_t
	if unix.Fstat(fd, &st) != nil || unix.Fstat(d.fd, &dirStat) != nil {
		return "", domaincore.ErrStorageUnavailable
	}
	if err := checkFileMetadata(&st, dirStat.Dev); err != nil {
		return "", err
	}
	if d.existingOnly && st.Size == 0 {
		// An empty placeholder is not an existing SQLite instance. In run
		// mode do not let the driver turn it into a freshly migrated database.
		return "", domaincore.ErrStorageFailure
	}
	if err := checkACL(fd, false); err != nil {
		return "", err
	}
	if d.databasePinned && (st.Dev != d.databaseDev || st.Ino != d.databaseIno) {
		return "", domaincore.ErrUnsafeDataDirectory
	}
	d.databasePinned, d.databaseDev, d.databaseIno = true, st.Dev, st.Ino
	if err := d.verify(ctx); err != nil {
		return "", err
	}
	return filepath.Join(d.path, DatabaseFileName), nil
}

func (d *Directory) Verify(ctx context.Context) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.verify(ctx)
}

func (d *Directory) verify(ctx context.Context) error {
	if !d.held {
		return domaincore.ErrDataDirectoryClosed
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// Rewalk without following any symlink; compare the currently named inode to
	// the inode we locked. Ancestor permissions prevent replacement by other UIDs.
	current, err := openDirectory(ctx, d.path, false, d.development)
	if err != nil {
		return err
	}
	defer unix.Close(current)
	var held, named unix.Stat_t
	if unix.Fstat(d.fd, &held) != nil || unix.Fstat(current, &named) != nil {
		return domaincore.ErrStorageUnavailable
	}
	if held.Dev != named.Dev || held.Ino != named.Ino {
		return domaincore.ErrUnsafeDataDirectory
	}
	if err := checkFilesystem(d.fd, d.development); err != nil {
		return err
	}
	if d.authorityBlocked {
		var st unix.Stat_t
		if unix.Fstatat(d.fd, authorityBlockFile, &st, unix.AT_SYMLINK_NOFOLLOW) != nil {
			return domaincore.ErrUnsafeDataDirectory
		}
	}
	if d.databasePinned {
		var st unix.Stat_t
		if unix.Fstatat(d.fd, DatabaseFileName, &st, unix.AT_SYMLINK_NOFOLLOW) != nil || st.Dev != d.databaseDev || st.Ino != d.databaseIno {
			return domaincore.ErrUnsafeDataDirectory
		}
	}
	return checkFiles(ctx, d.fd, held.Dev)
}

// Close is idempotent. Closing the descriptor releases the kernel lock, including
// on process death; there is no PID file to expire or stale lock file to delete.
func (d *Directory) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.held {
		return nil
	}
	fd := d.fd
	d.held = false
	d.fd = -1
	if err := unix.Close(fd); err != nil {
		return domaincore.ErrStorageFailure
	}
	return nil
}

func openDirectory(ctx context.Context, path string, create, development bool) (int, error) {
	if !filepath.IsAbs(path) || path == "/" || filepath.Clean(path) != path || strings.ContainsRune(path, '\x00') {
		return -1, domaincore.ErrInvalidArgument
	}
	fd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, domaincore.ErrStorageUnavailable
	}
	ok := false
	defer func() {
		if !ok {
			_ = unix.Close(fd)
		}
	}()
	if err := checkDirectory(fd, false); err != nil {
		return -1, err
	}
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	for index, part := range parts {
		if err := ctx.Err(); err != nil {
			return -1, err
		}
		last := index == len(parts)-1
		next, err := unix.Openat(fd, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if errors.Is(err, unix.ENOENT) && last && create {
			if err := checkFilesystem(fd, development); err != nil {
				return -1, err
			}
			mkdirErr := unix.Mkdirat(fd, part, 0700)
			if mkdirErr != nil && !errors.Is(mkdirErr, unix.EEXIST) {
				return -1, domaincore.ErrStorageUnavailable
			}
			if mkdirErr == nil && unix.Fsync(fd) != nil {
				return -1, domaincore.ErrStorageFailure
			}
			next, err = unix.Openat(fd, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		}
		if err != nil {
			return -1, pathError(err)
		}
		_ = unix.Close(fd)
		fd = next
		if err := checkDirectory(fd, last); err != nil {
			return -1, err
		}
	}
	ok = true
	return fd, nil
}

func pathError(err error) error {
	if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) || errors.Is(err, unix.EACCES) || errors.Is(err, unix.EPERM) {
		return domaincore.ErrUnsafeDataDirectory
	}
	return domaincore.ErrStorageUnavailable
}

func checkDirectory(fd int, final bool) error {
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil {
		return domaincore.ErrStorageUnavailable
	}
	if err := checkDirectoryMetadata(uint32(st.Mode), st.Uid, uint32(os.Geteuid()), final); err != nil {
		return err
	}
	return checkACL(fd, true)
}

func checkDirectoryMetadata(mode, owner, euid uint32, final bool) error {
	if mode&unix.S_IFMT != unix.S_IFDIR {
		return domaincore.ErrUnsafeDataDirectory
	}
	if final {
		if owner != euid || mode&07777 != 0700 {
			return domaincore.ErrUnsafeDataDirectory
		}
	} else {
		if owner != 0 && owner != euid || mode&06000 != 0 {
			return domaincore.ErrUnsafeDataDirectory
		}
		// Root-owned sticky parents such as /private/tmp prevent another user
		// from replacing our child. Otherwise no group/other write is allowed.
		if mode&0022 != 0 && !(owner == 0 && mode&unix.S_ISVTX != 0) {
			return domaincore.ErrUnsafeDataDirectory
		}
	}
	return nil
}

func allowedFile(name string) bool {
	switch name {
	case authorityBlockFile, DatabaseFileName, DatabaseFileName + "-wal", DatabaseFileName + "-shm", DatabaseFileName + "-journal":
		return true
	default:
		return false
	}
}

func checkFiles(ctx context.Context, dirfd int, device devID) error {
	fd, err := unix.Openat(dirfd, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return domaincore.ErrStorageUnavailable
	}
	f := os.NewFile(uintptr(fd), "instance-directory")
	defer f.Close()
	hasDatabase, hasSidecar := false, false
	for {
		entries, err := f.ReadDir(64)
		for _, entry := range entries {
			if err := ctx.Err(); err != nil {
				return err
			}
			if !allowedFile(entry.Name()) {
				return domaincore.ErrUnsafeDataDirectory
			}
			if entry.Name() == DatabaseFileName {
				hasDatabase = true
			} else if entry.Name() != authorityBlockFile {
				hasSidecar = true
			}
			if err := checkFile(dirfd, entry.Name(), device); err != nil {
				return err
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				if hasSidecar && !hasDatabase {
					return domaincore.ErrUnsafeDataDirectory
				}
				return nil
			}
			return domaincore.ErrStorageUnavailable
		}
	}
}

func checkFile(dirfd int, name string, device devID) error {
	var before unix.Stat_t
	if err := unix.Fstatat(dirfd, name, &before, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return pathError(err)
	}
	if err := checkFileMetadata(&before, device); err != nil {
		return err
	}
	fd, err := unix.Openat(dirfd, name, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return pathError(err)
	}
	defer unix.Close(fd)
	var after unix.Stat_t
	if unix.Fstat(fd, &after) != nil {
		return domaincore.ErrStorageUnavailable
	}
	if before.Dev != after.Dev || before.Ino != after.Ino {
		return domaincore.ErrUnsafeDataDirectory
	}
	if err := checkFileMetadata(&after, device); err != nil {
		return err
	}
	return checkACL(fd, false)
}

func checkFileMetadata(st *unix.Stat_t, device devID) error {
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&07777 != 0600 || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 || st.Dev != device {
		return domaincore.ErrUnsafeDataDirectory
	}
	return nil
}
