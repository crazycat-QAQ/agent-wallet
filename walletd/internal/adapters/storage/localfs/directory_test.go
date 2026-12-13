//go:build linux || darwin

package localfs

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"golang.org/x/sys/unix"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func options(t *testing.T) Options {
	t.Helper()
	// macOS's testing temp path may use /var -> /private/var. The API intentionally
	// refuses symlinks, so choose the actual physical test path before calling it.
	parent, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return Options{Path: filepath.Join(parent, "instance"), DevelopmentMode: true}
}

func acquire(t *testing.T, opts Options) *Directory {
	t.Helper()
	d, err := Acquire(context.Background(), opts)
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	return d
}

func assertError(t *testing.T, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("got %v, want %v", err, want)
	}
}

func TestDirectoryLifecycle(t *testing.T) {
	var zero Directory
	assertError(t, zero.Close(), nil)
	assertError(t, zero.Verify(context.Background()), domaincore.ErrDataDirectoryClosed)
	opts := options(t)
	d := acquire(t, opts)
	if !d.DevelopmentMode() {
		t.Fatal("development downgrade not reported")
	}
	info, err := os.Stat(opts.Path)
	if err != nil || info.Mode().Perm() != 0700 {
		t.Fatalf("directory permission: %v %v", info, err)
	}
	path, err := d.DatabasePath(context.Background())
	assertError(t, err, nil)
	if path != filepath.Join(opts.Path, DatabaseFileName) {
		t.Fatal("database filename was not fixed")
	}
	entries, err := os.ReadDir(opts.Path)
	if err != nil || len(entries) != 0 {
		t.Fatal("acquire should not create database or lock files")
	}
	flags, err := unix.FcntlInt(uintptr(d.fd), unix.F_GETFD, 0)
	if err != nil || flags&unix.FD_CLOEXEC == 0 {
		t.Fatalf("lock descriptor lacks CLOEXEC: %v", err)
	}
	_, err = Acquire(context.Background(), opts)
	assertError(t, err, domaincore.ErrDataDirectoryInUse)
	assertError(t, d.Close(), nil)
	assertError(t, d.Close(), nil)
	assertError(t, d.Verify(context.Background()), domaincore.ErrDataDirectoryClosed)
	_, err = d.DatabasePath(context.Background())
	assertError(t, err, domaincore.ErrDataDirectoryClosed)
	acquire(t, opts)
}

func TestPrepareDatabaseFilePreservesDataAndPinsIdentity(t *testing.T) {
	opts := options(t)
	d := acquire(t, opts)
	path, err := d.PrepareDatabaseFile(context.Background())
	assertError(t, err, nil)
	st, err := os.Stat(path)
	if err != nil || st.Mode().Perm() != 0600 || st.Size() != 0 {
		t.Fatalf("new database file: %v %v", st, err)
	}
	if err := os.WriteFile(path, []byte("preserve"), 0600); err != nil {
		t.Fatal(err)
	}
	_, err = d.PrepareDatabaseFile(context.Background())
	assertError(t, err, nil)
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "preserve" {
		t.Fatal("prepare truncated existing data")
	}
	if err := os.Rename(path, path+"-old"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("replacement"), 0600); err != nil {
		t.Fatal(err)
	}
	_, err = d.PrepareDatabaseFile(context.Background())
	assertError(t, err, domaincore.ErrUnsafeDataDirectory)
}

func TestRejectUnsafePathsBeforeCreatingData(t *testing.T) {
	for _, path := range []string{"", "relative/path", "/", "/a/../b", "/a//b", "/a/", "/bad\x00path"} {
		_, err := Acquire(context.Background(), Options{Path: path, DevelopmentMode: true})
		assertError(t, err, domaincore.ErrInvalidArgument)
	}
	t.Run("symlink directory", func(t *testing.T) {
		opts := options(t)
		target := filepath.Join(filepath.Dir(opts.Path), "target")
		if err := os.Mkdir(target, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, opts.Path); err != nil {
			t.Fatal(err)
		}
		_, err := Acquire(context.Background(), opts)
		assertError(t, err, domaincore.ErrUnsafeDataDirectory)
		opts.Path = filepath.Join(opts.Path, "child")
		_, err = Acquire(context.Background(), opts)
		assertError(t, err, domaincore.ErrUnsafeDataDirectory)
		entries, err := os.ReadDir(target)
		if err != nil || len(entries) != 0 {
			t.Fatal("symlink target was modified")
		}
	})
	t.Run("missing parent", func(t *testing.T) {
		opts := options(t)
		opts.Path = filepath.Join(opts.Path, "child")
		_, err := Acquire(context.Background(), opts)
		assertError(t, err, domaincore.ErrStorageUnavailable)
		if _, err := os.Stat(filepath.Dir(opts.Path)); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("must not create parent directories")
		}
	})
}

func TestRejectUnsafePermissions(t *testing.T) {
	for _, mode := range []os.FileMode{0755, 0770, 0777} {
		t.Run(fmt.Sprintf("mode-%o", mode), func(t *testing.T) {
			opts := options(t)
			if err := os.Mkdir(opts.Path, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(opts.Path, mode); err != nil {
				t.Fatal(err)
			}
			_, err := Acquire(context.Background(), opts)
			assertError(t, err, domaincore.ErrUnsafeDataDirectory)
			info, _ := os.Stat(opts.Path)
			if info.Mode().Perm() != mode {
				t.Fatal("existing permissions silently changed")
			}
		})
	}
	opts := options(t)
	parent := filepath.Dir(opts.Path)
	if err := os.Chmod(parent, 0777); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(parent, 0700) })
	_, err := Acquire(context.Background(), opts)
	assertError(t, err, domaincore.ErrUnsafeDataDirectory)
	if _, err := os.Stat(opts.Path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("created data under unsafe parent")
	}
}

func TestExistingFiles(t *testing.T) {
	for _, name := range []string{DatabaseFileName, DatabaseFileName + "-wal", DatabaseFileName + "-shm", DatabaseFileName + "-journal"} {
		t.Run(name, func(t *testing.T) {
			opts := options(t)
			d := acquire(t, opts)
			if err := os.WriteFile(filepath.Join(opts.Path, DatabaseFileName), nil, 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(opts.Path, name), []byte("CANARY"), 0600); err != nil {
				t.Fatal(err)
			}
			assertError(t, d.Verify(context.Background()), nil)
		})
	}
	for _, kind := range []string{"wide-file", "hard-link", "symlink", "fifo", "directory", "unexpected"} {
		t.Run(kind, func(t *testing.T) {
			opts := options(t)
			d := acquire(t, opts)
			path := filepath.Join(opts.Path, DatabaseFileName)
			var err error
			switch kind {
			case "wide-file":
				err = os.WriteFile(path, []byte("CANARY"), 0600)
				if err == nil {
					err = os.Chmod(path, 0644)
				}
			case "hard-link", "symlink":
				target := filepath.Join(filepath.Dir(opts.Path), "secret-canary")
				err = os.WriteFile(target, []byte("CANARY"), 0600)
				if err == nil && kind == "hard-link" {
					err = os.Link(target, path)
				} else if err == nil {
					err = os.Symlink(target, path)
				}
			case "fifo":
				err = unix.Mkfifo(path, 0600)
			case "directory":
				err = os.Mkdir(path, 0700)
			case "unexpected":
				err = os.WriteFile(filepath.Join(opts.Path, "other.db"), nil, 0600)
			}
			if err != nil {
				t.Fatal(err)
			}
			err = d.Verify(context.Background())
			assertError(t, err, domaincore.ErrUnsafeDataDirectory)
			if strings.Contains(err.Error(), opts.Path) || strings.Contains(err.Error(), "CANARY") {
				t.Fatal("error disclosed rejected path or data")
			}
			assertError(t, d.Close(), nil)
			_, err = Acquire(context.Background(), opts)
			assertError(t, err, domaincore.ErrUnsafeDataDirectory)
		})
	}
}

func TestOrphanedSidecarIsRejected(t *testing.T) {
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		t.Run(suffix, func(t *testing.T) {
			opts := options(t)
			d := acquire(t, opts)
			path := filepath.Join(opts.Path, DatabaseFileName+suffix)
			if err := os.WriteFile(path, []byte("CANARY"), 0600); err != nil {
				t.Fatal(err)
			}
			assertError(t, d.Verify(context.Background()), domaincore.ErrUnsafeDataDirectory)
			_ = d.Close()
			_, err := Acquire(context.Background(), opts)
			assertError(t, err, domaincore.ErrUnsafeDataDirectory)
			data, err := os.ReadFile(path)
			if err != nil || string(data) != "CANARY" {
				t.Fatal("orphaned recovery material was modified")
			}
		})
	}
}

func TestIdentityAndMetadataChecks(t *testing.T) {
	opts := options(t)
	opts.DevelopmentMode = false
	_, err := Acquire(context.Background(), opts)
	assertError(t, err, domaincore.ErrIsolationRequired)
	if _, err := os.Stat(opts.Path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("unconfigured identity created a data directory")
	}
	other, same, root := uint32(1002), uint32(1001), uint32(0)
	assertError(t, validateIdentity(Options{}, 1001, 1001), domaincore.ErrIsolationRequired)
	assertError(t, validateIdentity(Options{AIUID: &other}, 1001, 1001), nil)
	assertError(t, validateIdentity(Options{AIUID: &same}, 1001, 1001), domaincore.ErrIsolationRequired)
	assertError(t, validateIdentity(Options{AIUID: &root}, 1001, 1001), domaincore.ErrIsolationRequired)
	assertError(t, validateIdentity(Options{AIUID: &other}, 0, 0), domaincore.ErrIsolationRequired)
	assertError(t, validateIdentity(Options{DevelopmentMode: true}, 1001, 1002), domaincore.ErrIsolationRequired)
	assertError(t, validateIdentity(Options{DevelopmentMode: true}, 1001, 1001), nil)
	assertError(t, checkDirectoryMetadata(unix.S_IFDIR|0700, 1002, 1001, true), domaincore.ErrUnsafeDataDirectory)
	assertError(t, checkDirectoryMetadata(unix.S_IFDIR|0700, 1002, 1001, false), domaincore.ErrUnsafeDataDirectory)
	assertError(t, checkDirectoryMetadata(unix.S_IFDIR|01777, 0, 1001, false), nil)
	assertError(t, checkDirectoryMetadata(unix.S_IFDIR|01777, 1002, 1001, false), domaincore.ErrUnsafeDataDirectory)
	assertError(t, checkDirectoryMetadata(unix.S_IFDIR|02700, 1001, 1001, true), domaincore.ErrUnsafeDataDirectory)
	st := unix.Stat_t{Mode: unix.S_IFREG | 0600, Uid: uint32(os.Geteuid()) + 1, Nlink: 1}
	assertError(t, checkFileMetadata(&st, st.Dev), domaincore.ErrUnsafeDataDirectory)
	st.Uid = uint32(os.Geteuid())
	assertError(t, checkFileMetadata(&st, st.Dev+1), domaincore.ErrUnsafeDataDirectory)
}

func TestCancellationAndReplacedDirectory(t *testing.T) {
	opts := options(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := Acquire(ctx, opts)
	assertError(t, err, context.Canceled)
	if _, err := os.Stat(opts.Path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("cancelled acquire had filesystem side effects")
	}
	d := acquire(t, opts)
	assertError(t, d.Verify(ctx), context.Canceled)
	if err := os.Rename(opts.Path, opts.Path+"-moved"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(opts.Path, 0700); err != nil {
		t.Fatal(err)
	}
	_, err = d.DatabasePath(context.Background())
	assertError(t, err, domaincore.ErrUnsafeDataDirectory)
}

func TestConcurrentAcquisition(t *testing.T) {
	opts := options(t)
	type result struct {
		d   *Directory
		err error
	}
	results := make(chan result, 8)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			d, err := Acquire(context.Background(), opts)
			results <- result{d, err}
		}()
	}
	wg.Wait()
	close(results)
	winners := 0
	for r := range results {
		if r.err == nil {
			winners++
			t.Cleanup(func() { _ = r.d.Close() })
		} else {
			assertError(t, r.err, domaincore.ErrDataDirectoryInUse)
		}
	}
	if winners != 1 {
		t.Fatalf("got %d independent writers", winners)
	}
}

func TestDirectoryProcessHelper(t *testing.T) {
	path := os.Getenv("WALLETD_DIRECTORY_HELPER_PATH")
	if path == "" {
		return
	}
	d, err := Acquire(context.Background(), Options{Path: path, DevelopmentMode: true})
	if err != nil {
		fmt.Println(err)
		os.Exit(17)
	}
	fmt.Println("READY")
	_, _ = os.Stdin.Read(make([]byte, 1))
	_ = d.Close()
	os.Exit(0)
}

func TestProcessLockAndKillRecovery(t *testing.T) {
	opts := options(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestDirectoryProcessHelper$")
	cmd.Env = append(os.Environ(), "WALLETD_DIRECTORY_HELPER_PATH="+opts.Path)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer stdin.Close()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	})
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil || line != "READY\n" {
		t.Fatalf("helper failed: %q %v", line, err)
	}
	_, err = Acquire(context.Background(), opts)
	assertError(t, err, domaincore.ErrDataDirectoryInUse)
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err == nil {
		t.Fatal("expected killed helper")
	}
	// No lock-file deletion, PID inspection or timeout is needed after a crash.
	acquire(t, opts)
}
