//go:build linux || darwin

package localfs

import (
	"context"
	"errors"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func snapshot(t *testing.T, opts Options) *Snapshot {
	t.Helper()
	s, err := NewSnapshot(context.Background(), opts)
	assertError(t, err, nil)
	t.Cleanup(func() { assertError(t, s.Close(), nil) })
	return s
}

func fillSnapshot(t *testing.T, s *Snapshot) string {
	t.Helper()
	path, err := s.Path(context.Background())
	assertError(t, err, nil)
	assertError(t, os.WriteFile(path, []byte("closed snapshot fixture"), 0600), nil)
	return path
}

func TestSnapshotPublicationAndRootLock(t *testing.T) {
	var zero Snapshot
	assertError(t, zero.Close(), nil)
	assertError(t, zero.Publish(context.Background()), domaincore.ErrDataDirectoryClosed)
	opts := options(t)
	s := snapshot(t, opts)
	_, err := NewSnapshot(context.Background(), opts)
	assertError(t, err, domaincore.ErrDataDirectoryInUse)
	fillSnapshot(t, s)
	assertError(t, s.Publish(context.Background()), nil)
	assertError(t, s.Publish(context.Background()), domaincore.ErrAlreadyExists)
	path, err := s.Path(context.Background())
	assertError(t, err, nil)
	if path != filepath.Join(opts.Path, s.ID(), DatabaseFileName) {
		t.Fatal("wrong published path")
	}
	assertError(t, s.Close(), nil)
	_, err = s.Path(context.Background())
	assertError(t, err, domaincore.ErrDataDirectoryClosed)
	_ = snapshot(t, opts) // Root lock released; previous backup is not reused.
}

func TestSnapshotRefusesUnsafeRoots(t *testing.T) {
	for _, kind := range []string{"wide-permissions", "symlink", "file"} {
		t.Run(kind, func(t *testing.T) {
			opts := options(t)
			switch kind {
			case "wide-permissions":
				assertError(t, os.Mkdir(opts.Path, 0755), nil)
				assertError(t, os.Chmod(opts.Path, 0755), nil)
			case "symlink":
				assertError(t, os.Symlink(filepath.Dir(opts.Path), opts.Path), nil)
			case "file":
				assertError(t, os.WriteFile(opts.Path, []byte("keep"), 0600), nil)
			}
			_, err := NewSnapshot(context.Background(), opts)
			assertError(t, err, domaincore.ErrUnsafeDataDirectory)
		})
	}
}

func TestBackupRootCannotAliasSource(t *testing.T) {
	opts := options(t)
	d := acquire(t, opts)
	for _, path := range []string{opts.Path, filepath.Join(opts.Path, "new-backups")} {
		assertError(t, d.ValidateBackupRoot(context.Background(), path), domaincore.ErrUnsafeDataDirectory)
	}
	alias := filepath.Join(filepath.Dir(opts.Path), strings.ToUpper(filepath.Base(opts.Path)))
	if st, err := os.Stat(alias); err == nil {
		original, err := os.Stat(opts.Path)
		assertError(t, err, nil)
		if os.SameFile(st, original) {
			assertError(t, d.ValidateBackupRoot(context.Background(), filepath.Join(alias, "new-backups")), domaincore.ErrUnsafeDataDirectory)
		}
	}
	assertError(t, d.ValidateBackupRoot(context.Background(), filepath.Join(filepath.Dir(opts.Path), "separate-backups")), nil)
}

func TestSnapshotFailuresPreserveStagingAndNeverReplace(t *testing.T) {
	for _, kind := range []string{"existing-final", "empty", "sidecar", "canceled", "replaced-inode", "hardlink", "wide-file"} {
		t.Run(kind, func(t *testing.T) {
			opts := options(t)
			s := snapshot(t, opts)
			path, err := s.Path(context.Background())
			assertError(t, err, nil)
			if kind != "empty" {
				fillSnapshot(t, s)
			}
			final := filepath.Join(opts.Path, s.ID())
			ctx := context.Background()
			want := error(domaincore.ErrStorageFailure)
			switch kind {
			case "existing-final":
				assertError(t, os.Mkdir(final, 0700), nil)
				assertError(t, os.WriteFile(filepath.Join(final, "keep"), []byte("original"), 0600), nil)
				want = domaincore.ErrAlreadyExists
			case "sidecar":
				assertError(t, os.WriteFile(path+"-wal", []byte("wal"), 0600), nil)
			case "canceled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
				want = context.Canceled
			case "replaced-inode":
				assertError(t, os.Rename(path, filepath.Join(opts.Path, "old-file")), nil)
				assertError(t, os.WriteFile(path, []byte("replacement"), 0600), nil)
				want = domaincore.ErrUnsafeDataDirectory
			case "hardlink":
				assertError(t, os.Link(path, filepath.Join(opts.Path, "alias")), nil)
				want = domaincore.ErrUnsafeDataDirectory
			case "wide-file":
				assertError(t, os.Chmod(path, 0644), nil)
				want = domaincore.ErrUnsafeDataDirectory
			}
			assertError(t, s.Publish(ctx), want)
			if kind == "existing-final" {
				data, err := os.ReadFile(filepath.Join(final, "keep"))
				if err != nil || string(data) != "original" {
					t.Fatal("existing backup overwritten")
				}
			} else if _, err := os.Stat(final); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("invalid snapshot published")
			}
			if _, err := os.Stat(filepath.Dir(path)); err != nil {
				t.Fatal("failure evidence deleted")
			}
		})
	}
}
