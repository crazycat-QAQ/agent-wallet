//go:build linux || darwin

package localfs

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
)

// Snapshot owns a fresh staging directory inside a protected backup root. The
// caller must close all SQLite handles before Publish/Close. Failed stages stay
// under .partial-* for operator inspection; no existing backup is deleted.
// Like Directory, this protects against other UIDs, not malicious same-UID code.
// It is used by one maintenance operation, not concurrently.
type Snapshot struct {
	rootFD    int
	rootOpen  bool
	root      Options
	dir       *Directory
	id, stage string
	published bool
}

// ValidateBackupRoot rejects filesystem aliases of this directory and its
// descendants before creating anything (including case aliases on macOS).
// String-prefix validation alone cannot establish this filesystem boundary.
func (d *Directory) ValidateBackupRoot(ctx context.Context, path string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.verify(ctx); err != nil {
		return err
	}
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return domaincore.ErrInvalidArgument
	}
	var source unix.Stat_t
	if unix.Fstat(d.fd, &source) != nil {
		return domaincore.ErrStorageUnavailable
	}
	for p := path; ; p = filepath.Dir(p) {
		if err := ctx.Err(); err != nil {
			return err
		}
		var st unix.Stat_t
		err := unix.Stat(p, &st) // Read-only identity lookup; NewSnapshot forbids symlinks.
		if err == nil && st.Dev == source.Dev && st.Ino == source.Ino {
			return domaincore.ErrUnsafeDataDirectory
		}
		if err != nil && !errors.Is(err, unix.ENOENT) {
			return pathError(err)
		}
		if p == "/" {
			return nil
		}
	}
}

func NewSnapshot(ctx context.Context, opts Options) (_ *Snapshot, err error) {
	if ctx == nil {
		return nil, domaincore.ErrInvalidArgument
	}
	if err := validateIdentity(opts, os.Getuid(), os.Geteuid()); err != nil {
		return nil, err
	}
	fd, err := openDirectory(ctx, opts.Path, true, opts.DevelopmentMode)
	if err != nil {
		return nil, err
	}
	s := &Snapshot{rootFD: fd, rootOpen: true, root: opts}
	defer func() {
		if err != nil {
			_ = s.Close()
		}
	}()
	if err = checkFilesystem(fd, opts.DevelopmentMode); err != nil {
		return nil, err
	}
	if err = unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		if errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EAGAIN) {
			return nil, domaincore.ErrDataDirectoryInUse
		}
		return nil, domaincore.ErrStorageUnavailable
	}
	var token [16]byte
	if _, err = rand.Read(token[:]); err != nil {
		return nil, domaincore.ErrStorageFailure
	}
	s.id = hex.EncodeToString(token[:])
	s.stage = ".partial-" + s.id
	// Neither staging nor final destinations are reused, even on an ID collision.
	var st unix.Stat_t
	if e := unix.Fstatat(fd, s.id, &st, unix.AT_SYMLINK_NOFOLLOW); !errors.Is(e, unix.ENOENT) {
		if e == nil {
			return nil, domaincore.ErrAlreadyExists
		}
		return nil, pathError(e)
	}
	if err = unix.Mkdirat(fd, s.stage, 0700); err != nil {
		if errors.Is(err, unix.EEXIST) {
			return nil, domaincore.ErrAlreadyExists
		}
		return nil, pathError(err)
	}
	if unix.Fsync(fd) != nil {
		return nil, domaincore.ErrStorageFailure
	}
	stageOpts := opts
	stageOpts.ExistingOnly = false // A published backup always starts in a new staging directory.
	stageOpts.Path = filepath.Join(opts.Path, s.stage)
	s.dir, err = Acquire(ctx, stageOpts)
	if err != nil {
		return nil, err
	}
	if _, err = s.dir.PrepareDatabaseFile(ctx); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Snapshot) ID() string { return s.id }

func (s *Snapshot) Path(ctx context.Context) (string, error) {
	if s.dir == nil || !s.rootOpen {
		return "", domaincore.ErrDataDirectoryClosed
	}
	return s.dir.DatabasePath(ctx)
}

func (s *Snapshot) verifyRoot(ctx context.Context) error {
	fd, err := openDirectory(ctx, s.root.Path, false, s.root.DevelopmentMode)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	var held, named unix.Stat_t
	if unix.Fstat(s.rootFD, &held) != nil || unix.Fstat(fd, &named) != nil {
		return domaincore.ErrStorageUnavailable
	}
	if held.Dev != named.Dev || held.Ino != named.Ino {
		return domaincore.ErrUnsafeDataDirectory
	}
	return checkFilesystem(s.rootFD, s.root.DevelopmentMode)
}

// Publish syncs a closed, self-contained snapshot then renames the directory
// atomically without replacement. An error after rename may leave the final ID;
// callers must not treat it as a durable successful backup or remove it blindly.
func (s *Snapshot) Publish(ctx context.Context) error {
	if s.dir == nil || !s.rootOpen {
		return domaincore.ErrDataDirectoryClosed
	}
	if s.published {
		return domaincore.ErrAlreadyExists
	}
	if err := s.verifyRoot(ctx); err != nil {
		return err
	}
	s.dir.mu.Lock()
	defer s.dir.mu.Unlock()
	if err := s.dir.verify(ctx); err != nil {
		return err
	}
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		var st unix.Stat_t
		if err := unix.Fstatat(s.dir.fd, DatabaseFileName+suffix, &st, unix.AT_SYMLINK_NOFOLLOW); !errors.Is(err, unix.ENOENT) {
			return domaincore.ErrStorageFailure // Only standalone files are published.
		}
	}
	fd, err := unix.Openat(s.dir.fd, DatabaseFileName, unix.O_RDWR|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return pathError(err)
	}
	var st unix.Stat_t
	statErr := unix.Fstat(fd, &st)
	syncErr := unix.Fsync(fd)
	closeErr := unix.Close(fd)
	if statErr != nil || syncErr != nil || closeErr != nil || st.Size == 0 {
		return domaincore.ErrStorageFailure
	}
	if st.Ino != s.dir.databaseIno || st.Dev != s.dir.databaseDev {
		return domaincore.ErrUnsafeDataDirectory
	}
	if unix.Fsync(s.dir.fd) != nil {
		return domaincore.ErrStorageFailure
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := renameSnapshot(s.rootFD, s.stage, s.id); err != nil {
		if errors.Is(err, unix.EEXIST) {
			return domaincore.ErrAlreadyExists
		}
		return pathError(err)
	}
	s.published = true
	s.dir.path = filepath.Join(s.root.Path, s.id)
	if unix.Fsync(s.rootFD) != nil {
		return domaincore.ErrStorageFailure
	}
	return nil
}

func (s *Snapshot) Close() error {
	var err error
	if s.dir != nil {
		err = s.dir.Close()
	}
	if s.rootOpen {
		if e := unix.Close(s.rootFD); e != nil {
			err = domaincore.ErrStorageFailure
		}
		s.rootFD = -1
		s.rootOpen = false
	}
	return err
}
