//go:build linux || darwin

package localfs

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/recovery"
	"golang.org/x/sys/unix"
	"io"
	"os"
)

// RecoveryFiles reuses directory/ACL/no-follow checks. Each immutable packet is
// fsynced before atomic rename publication and root fsync. No credential is held.
type RecoveryFiles struct{ opts Options }

func NewRecoveryFiles(opts Options) *RecoveryFiles { return &RecoveryFiles{opts: opts} }
func (s *RecoveryFiles) open(ctx context.Context) (int, error) {
	if s == nil || ctx == nil {
		return -1, core.ErrInvalidArgument
	}
	if e := validateIdentity(s.opts, os.Getuid(), os.Geteuid()); e != nil {
		return -1, e
	}
	return openDirectory(ctx, s.opts.Path, true, s.opts.DevelopmentMode)
}
func (s *RecoveryFiles) Put(ctx context.Context, p model.Envelope) error {
	if p.Validate() != nil {
		return core.ErrRecoveryPackageInvalid
	}
	fd, e := s.open(ctx)
	if e != nil {
		return e
	}
	defer unix.Close(fd)
	raw, e := json.Marshal(p)
	if e != nil {
		return core.ErrRecoveryPackageInvalid
	}
	if prior, e := readRecovery(ctx, fd, p.ID()); e == nil {
		if prior.Identity != p.Identity || !bytes.Equal(prior.Ciphertext, p.Ciphertext) {
			return core.ErrIdempotencyConflict
		}
		return syncRecovery(fd)
	} else if !errors.Is(e, core.ErrNotFound) {
		return e
	}
	var random [16]byte
	if _, e = rand.Read(random[:]); e != nil {
		return core.ErrEntropyFailure
	}
	tmp := ".partial-" + hex.EncodeToString(random[:])
	out, e := unix.Openat(fd, tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if e != nil {
		return pathError(e)
	}
	defer unix.Unlinkat(fd, tmp, 0)
	f := os.NewFile(uintptr(out), "encrypted-recovery")
	_, e = f.Write(raw)
	if e == nil {
		e = f.Sync()
	}
	closeErr := f.Close()
	if e != nil || closeErr != nil {
		return core.ErrStorageFailure
	}
	if e = ctx.Err(); e != nil {
		return e
	}
	if e = renameSnapshot(fd, tmp, p.ID()); e != nil {
		if !errors.Is(e, unix.EEXIST) {
			return pathError(e)
		}
		prior, e := readRecovery(ctx, fd, p.ID())
		if e != nil {
			return e
		}
		if prior.Identity != p.Identity || !bytes.Equal(prior.Ciphertext, p.Ciphertext) {
			return core.ErrIdempotencyConflict
		}
	}

	return syncRecovery(fd)
}
func syncRecovery(fd int) error {
	if unix.Fsync(fd) != nil {
		return core.ErrStorageFailure
	}
	return nil
}
func (s *RecoveryFiles) Get(ctx context.Context, id string) (model.Envelope, error) {
	fd, e := s.open(ctx)
	if e != nil {
		return model.Envelope{}, e
	}
	defer unix.Close(fd)
	return readRecovery(ctx, fd, id)
}
func readRecovery(ctx context.Context, fd int, id string) (model.Envelope, error) {
	var p model.Envelope
	if !model.ValidID(id) {
		return p, core.ErrInvalidArgument
	}
	if e := ctx.Err(); e != nil {
		return p, e
	}
	n, e := unix.Openat(fd, id, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if errors.Is(e, unix.ENOENT) {
		return p, core.ErrNotFound
	}
	if e != nil {
		return p, pathError(e)
	}
	f := os.NewFile(uintptr(n), "encrypted-recovery")
	defer f.Close()
	var st unix.Stat_t
	if unix.Fstat(n, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&07777 != 0600 || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 || st.Size > 65536 {
		return p, core.ErrUnsafeDataDirectory
	}
	if e = checkACL(n, false); e != nil {
		return p, e
	}
	raw, e := io.ReadAll(io.LimitReader(f, 65537))
	if e != nil || len(raw) > 65536 {
		return p, core.ErrRecoveryPackageInvalid
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&p) != nil || p.Validate() != nil || p.ID() != id {
		return model.Envelope{}, core.ErrRecoveryPackageInvalid
	}
	if d.Decode(&struct{}{}) != io.EOF {
		return model.Envelope{}, core.ErrRecoveryPackageInvalid
	}
	return p, ctx.Err()
}
