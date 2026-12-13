package keyruntime

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/wallet"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	storagemodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/storage"
	walletmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

type backupReadinessAccess struct{ runtime *KeyRuntime }
type backupReadinessSession struct {
	access    *backupReadinessAccess
	ctx       context.Context
	cancel    context.CancelFunc
	stop      func() bool
	work      *runtimeWork
	borrow    walletKeyBorrow
	binding   walletBorrowBinding
	request   walletmodel.LocalHDBackupReadyRequest
	before    backupSnapshot
	operation storagemodel.OperationRecord
	once      sync.Once
}

func NewBackupReadinessRuntime(runtime *KeyRuntime) (wallet.BackupReadinessRuntime, error) {
	if runtime == nil || runtime.cache == nil || runtime.wallets == nil || runtime.instances == nil {
		return nil, domaincore.ErrInvalidArgument
	}
	return &backupReadinessAccess{runtime}, nil
}
func (a *backupReadinessAccess) WithinTransaction(c context.Context, f func(storageports.TxPorts) error) error {
	return a.runtime.wallets.store.WithinTransaction(c, f)
}

func (a *backupReadinessAccess) BeginBackupReadiness(ctx context.Context, q walletmodel.LocalHDBackupReadyRequest) (result wallet.BackupReadinessSession, err error) {
	defer func() {
		err = keyServiceError(err)
		if err != nil {
			result = nil
		}
	}()
	if ctx == nil || q.Validate() != nil {
		return nil, domaincore.ErrInvalidArgument
	}
	r := a.runtime
	if err = r.checkScope(ctx, walletScope(q.Backup.Root.Ref)); err != nil {
		return nil, err
	}
	work, err := r.cache.startWorkFor(ctx, walletScope(q.Backup.Root.Ref), true)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(work.ctx, keyHandleTimeout)
	borrow, err := r.wallets.access.borrow(ctx, q.Backup.Lease)
	if err != nil || borrow == nil {
		cancel()
		r.cache.finishWork(work)
		if err != nil {
			return nil, err
		}
		return nil, domaincore.ErrWalletLocked
	}
	bb := borrow.binding().clone()
	ctx, cancelLease := context.WithDeadline(ctx, bb.expiresAt)
	s := &backupReadinessSession{access: a, ctx: ctx, cancel: func() { cancelLease(); cancel() }, work: work, borrow: borrow, binding: bb, request: q}
	s.stop = context.AfterFunc(borrow.Context(), s.cancel)
	accepted := false
	defer func() {
		if !accepted {
			s.Close()
		}
	}()
	if err = r.checkRoot(ctx); err != nil {
		return nil, err
	}
	err = a.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
		var e error
		s.before, s.operation, e = readReadinessSource(tx, q)
		if e != nil {
			return e
		}
		for _, typ := range backupSecretTypes(s.before.root.HasPassphrase) {
			if !slices.Contains(bb.purposes, typ.Purpose()) {
				return domaincore.ErrInvalidLease
			}
		}
		return s.Check(tx)
	})
	if err != nil {
		return nil, err
	}
	accepted = true
	return s, nil
}

func readReadinessSource(tx storageports.TxPorts, q walletmodel.LocalHDBackupReadyRequest) (v backupSnapshot, op storagemodel.OperationRecord, err error) {
	v, err = readBackupSnapshotTx(tx.Context(), tx, q.Backup)
	if err != nil {
		return v, op, err
	}
	if v.root.Creation.CreationID != q.CreationID || v.keys.wallet.State != domaincore.WalletMaterialStaged {
		return v, op, domaincore.ErrInvalidTransition
	}
	op, err = tx.Operations().Get(tx.Context(), domaincore.OperationRef{Scope: domaincore.OperationScope{InstanceID: q.Backup.Root.Ref.InstanceID}, OperationID: q.CreationID})
	if err != nil {
		return v, op, err
	}
	if op.Kind != domaincore.OperationWalletCreate || op.State != domaincore.OperationRunning || !op.CreatedAt.Equal(v.root.Creation.CreatedAt) {
		return v, op, domaincore.ErrInvalidTransition
	}
	return v, op, nil
}

func (s *backupReadinessSession) Check(tx storageports.TxPorts) error {
	if tx == nil {
		return domaincore.ErrInvalidArgument
	}
	if err := s.ctx.Err(); err != nil {
		return err
	}
	r := s.access.runtime
	if err := r.checkCachedRootTx(tx); err != nil {
		return err
	}
	current, op, err := readReadinessSource(tx, s.request)
	if err != nil {
		return err
	}
	if err = r.wallets.checkBorrow(tx.Context(), s.request.Backup.Lease, s.binding, s.borrow, current.keys); err != nil {
		return err
	}
	if !sameBackupSnapshot(s.before, current) || readinessSourceHash(s.before, s.operation) != readinessSourceHash(current, op) {
		return domaincore.ErrVersionConflict
	}
	return s.ctx.Err()
}

// Public/encrypted source commitment v1. No password, plaintext or Recovery Key
// is hashed. Versions are rechecked in the transaction independently of this hash.
func readinessSourceHash(v backupSnapshot, op storagemodel.OperationRecord) [32]byte {
	b := []byte("walletd/local-hd/backup-ready-source/v1\x00")
	text := func(x string) { b = binary.BigEndian.AppendUint64(b, uint64(len(x))); b = append(b, x...) }
	number := func(x uint64) { b = binary.BigEndian.AppendUint64(b, x) }
	for _, x := range []string{string(v.keys.parent.ID), string(v.keys.parent.NodeRole), v.keys.parent.Environment, string(v.keys.parent.State), v.keys.parent.CreatedAt.UTC().Format(time.RFC3339Nano), v.keys.parent.UpdatedAt.UTC().Format(time.RFC3339Nano), string(v.keys.wallet.Mode), string(v.keys.wallet.State), v.keys.wallet.CreatedAt.UTC().Format(time.RFC3339Nano), v.keys.wallet.UpdatedAt.UTC().Format(time.RFC3339Nano), string(v.root.Creation.CreationID), string(v.root.Creation.Kind), v.root.Creation.CreatedAt.UTC().Format(time.RFC3339Nano), string(op.Kind), string(op.State), op.CreatedAt.UTC().Format(time.RFC3339Nano), op.UpdatedAt.UTC().Format(time.RFC3339Nano), string(op.ErrorCode)} {
		text(x)
	}
	for _, n := range []uint64{uint64(v.keys.parent.Version), uint64(v.keys.parent.OwnerPublicKeyVersion), uint64(v.keys.wallet.Version), uint64(v.keys.version), uint64(v.root.DataKeyVersion), uint64(op.Version)} {
		number(n)
	}
	i := walletmodel.LocalHDBackupIdentity{Binding: v.root.Creation.Binding, Environment: v.keys.parent.Environment, BackendID: v.root.BackendID, Root: v.root.Root, Encoding: v.root.Encoding, HasPassphrase: v.root.HasPassphrase}
	identity, _ := i.Hash()
	b = append(b, identity[:]...)
	wrapped := wrapperFingerprint(v.keys.envelope.WrappedWDK, v.keys.envelope.DataKeyVersion)
	b = append(b, wrapped[:]...)
	for index, e := range v.blobs {
		number(uint64(v.versions[index]))
		number(uint64(e.EnvelopeVersion))
		number(uint64(e.DataKeyVersion))
		text(string(e.CipherAlgorithm))
		text(string(e.Purpose))
		text(string(e.Nonce))
		h := sha256.Sum256(e.Ciphertext)
		b = append(b, h[:]...)
		b = append(b, e.AADHash[:]...)
	}
	h := sha256.Sum256(op.Result)
	b = append(b, h[:]...)
	return sha256.Sum256(b)
}

func (s *backupReadinessSession) Context() context.Context { return s.ctx }
func (s *backupReadinessSession) Candidate() walletmodel.LocalHDCandidate {
	return walletmodel.LocalHDCandidate{Creation: s.before.root.Creation, OperationState: s.operation.State, Wallet: s.before.keys.wallet, Root: s.before.root}
}
func (s *backupReadinessSession) Operation() storagemodel.OperationRecord {
	v := s.operation
	v.Result = bytes.Clone(v.Result)
	return v
}
func (s *backupReadinessSession) Identity() walletmodel.LocalHDBackupIdentity {
	return walletmodel.LocalHDBackupIdentity{Binding: s.before.root.Creation.Binding, Environment: s.before.keys.parent.Environment, BackendID: s.before.root.BackendID, Root: s.before.root.Root, Encoding: s.before.root.Encoding, HasPassphrase: s.before.root.HasPassphrase}
}
func (s *backupReadinessSession) SourceHash() [32]byte {
	return readinessSourceHash(s.before, s.operation)
}
func (s *backupReadinessSession) Close() {
	s.once.Do(func() { s.cancel(); s.stop(); s.borrow.release(); s.access.runtime.cache.finishWork(s.work) })
}
func (*backupReadinessSession) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("[REDACTED BACKUP READINESS SESSION]"))
}
func (*backupReadinessSession) LogValue() slog.Value {
	return slog.StringValue("[REDACTED BACKUP READINESS SESSION]")
}
func (*backupReadinessSession) MarshalJSON() ([]byte, error) {
	return nil, domaincore.ErrSecretEncoding
}
func (*backupReadinessSession) MarshalText() ([]byte, error) {
	return nil, domaincore.ErrSecretEncoding
}
func (*backupReadinessSession) MarshalBinary() ([]byte, error) {
	return nil, domaincore.ErrSecretEncoding
}
func (*backupReadinessSession) GobEncode() ([]byte, error) { return nil, domaincore.ErrSecretEncoding }
