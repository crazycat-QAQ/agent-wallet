//go:build linux || darwin

package keyruntime

import (
	"context"
	"errors"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/bip39mnemonic"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/localhd"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/wallet"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	walletmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	walletports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/wallet"
)

type readinessFixture struct {
	backupFixture
	access  wallet.BackupReadinessRuntime
	service *wallet.LocalHDBackupReadiness
	request walletmodel.LocalHDBackupReadyRequest
	pkg     walletmodel.LocalHDRecoveryPackage
}

func newReadinessFixture(t *testing.T) readinessFixture {
	t.Helper()
	f := newBackupFixture(t, true)
	ctx := context.Background()
	pkg, e := f.service.Create(ctx, f.request, f.key)
	expect(t, e, nil)
	a, e := NewBackupReadinessRuntime(f.r)
	expect(t, e, nil)
	s, e := wallet.NewLocalHDBackupReadiness(a, f.service)
	expect(t, e, nil)
	return readinessFixture{f, a, s, walletmodel.LocalHDBackupReadyRequest{Backup: f.request, CreationID: f.candidate.Creation.CreationID, VerificationID: "verify-1"}, pkg}
}
func assertReadinessUnchanged(t *testing.T, f readinessFixture) {
	t.Helper()
	expect(t, f.store.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error {
		w, e := tx.Wallets().Get(tx.Context(), f.request.Backup.Root.Ref)
		if e != nil {
			return e
		}
		if w.State != domaincore.WalletMaterialStaged {
			t.Fatal("failed verification advanced wallet")
		}
		v, e := tx.LocalHD().GetBackupVerification(tx.Context(), w.Ref)
		if e != domaincore.ErrNotFound || v != (walletmodel.LocalHDBackupVerification{}) {
			t.Fatal("failed verification left a checkpoint", e)
		}
		return nil
	}), nil)
}

func TestBackupReadinessRealVerificationAtomicCheckpointAndReplay(t *testing.T) {
	f := newReadinessFixture(t)
	ctx := context.Background()
	before, e := f.backupFixture.access.(*walletBackupAccess).read(ctx, f.request.Backup)
	expect(t, e, nil)
	result, e := f.service.MarkReady(ctx, f.request, f.pkg, f.key)
	expect(t, e, nil)
	if result.Wallet.State != domaincore.WalletBackupReady || result.Wallet.Version != 3 || result.Operation.State != domaincore.OperationRunning || result.Verification.Validate() != nil || result.Verification.PackageHash != f.pkg.Hash() || result.Verification.Backup.Identity != f.identity {
		t.Fatal("incorrect durable readiness")
	}
	inspected, e := f.service.Inspect(ctx, result.Wallet.Ref, f.request.VerificationID)
	expect(t, e, nil)
	if !reflect.DeepEqual(result, inspected) {
		t.Fatal("checkpoint differs after commit")
	}
	after, e := f.backupFixture.access.(*walletBackupAccess).read(ctx, f.request.Backup)
	expect(t, e, nil)
	if before.root != after.root || before.versions != after.versions || before.keys.version != after.keys.version || wrapperFingerprint(before.keys.envelope.WrappedWDK, 1) != wrapperFingerprint(after.keys.envelope.WrappedWDK, 1) {
		t.Fatal("readiness rewrote private material or WDK")
	}
	for i := range before.blobs {
		if !sameHDEnvelope(before.blobs[i], after.blobs[i]) {
			t.Fatal("readiness re-encrypted secret")
		}
	}
	// The old live grant is stale after wallet CAS. Reconciliation uses the
	// historical checkpoint and Recovery Key, never revives that old grant.
	if e = f.backupFixture.access.WithBackupMaterial(ctx, f.request.Backup, func(context.Context, walletmodel.LocalHDBackupIdentity, walletmodel.ImportedMnemonicMaterial) error {
		t.Fatal("stale lease became usable")
		return nil
	}); e == nil {
		t.Fatal("old lease survived version change")
	}
	again, e := f.service.MarkReady(ctx, f.request, f.pkg, f.key)
	expect(t, e, nil)
	if !reflect.DeepEqual(again, result) {
		t.Fatal("replay changed checkpoint/version")
	}
	bad := f.request
	bad.VerificationID = "verify-other"
	if out, e := f.service.MarkReady(ctx, bad, f.pkg, f.key); e != domaincore.ErrIdempotencyConflict || !reflect.ValueOf(out).IsZero() {
		t.Fatal("replacement verification ID was accepted", e)
	}
	raw := f.pkg.Bytes()
	raw[len(raw)-1] ^= 1
	changed, e := walletmodel.NewLocalHDRecoveryPackage(raw)
	expect(t, e, nil)
	if out, e := f.service.MarkReady(ctx, f.request, changed, f.key); e != domaincore.ErrIdempotencyConflict || !reflect.ValueOf(out).IsZero() {
		t.Fatal("same ID accepted different backup", e)
	}
	wrong := testSecret(t, "01234567890123456789012345678901")
	if out, e := f.service.MarkReady(ctx, f.request, f.pkg, wrong); e == nil || !reflect.ValueOf(out).IsZero() {
		t.Fatal("replay skipped recovery-key validation")
	}
	// Reopening a runtime never restores a key grant. Public checkpoint reads
	// and offline proof reconciliation still work, while signing stays closed.
	closeRuntime(t, f.r)
	reopened, e := f.service.Inspect(ctx, result.Wallet.Ref, f.request.VerificationID)
	expect(t, e, nil)
	if reopened.Verification != result.Verification {
		t.Fatal("closing runtime lost durable checkpoint")
	}
	again, e = f.service.MarkReady(ctx, f.request, f.pkg, f.key)
	expect(t, e, nil)
	if again.Wallet.State != domaincore.WalletBackupReady {
		t.Fatal("reconciliation activated wallet")
	}
}

func TestBackupReadinessWrongKeysProofsAndLeasesNeverAdvance(t *testing.T) {
	f := newReadinessFixture(t)
	ctx := context.Background()
	for _, mode := range []string{"wrong-key", "ciphertext", "wrong-creation", "wrong-root", "forged-lease", "canceled"} {
		q, pkg, key, c := f.request, f.pkg, f.key, ctx
		switch mode {
		case "wrong-key":
			key = testSecret(t, "01234567890123456789012345678901")
		case "ciphertext":
			raw := pkg.Bytes()
			raw[len(raw)-1] ^= 1
			var e error
			pkg, e = walletmodel.NewLocalHDRecoveryPackage(raw)
			expect(t, e, nil)
		case "wrong-creation":
			q.CreationID = "other-creation"
		case "wrong-root":
			q.Backup.Root.KeyRef = "other-key"
		case "forged-lease":
			q.Backup.Lease.Token[0] ^= 1
		case "canceled":
			var cancel context.CancelFunc
			c, cancel = context.WithCancel(ctx)
			cancel()
		}
		if out, e := f.service.MarkReady(c, q, pkg, key); e == nil || !reflect.ValueOf(out).IsZero() {
			t.Fatal("invalid readiness succeeded", mode, e)
		}
		assertReadinessUnchanged(t, f)
	}
	lease, e := f.r.WalletLocker().Unlock(ctx, f.request.Backup.Root.Ref, secretmodel.UnlockRequest{Password: f.password, Policy: secretmodel.UnlockPolicy{Purposes: []secretmodel.SecretPurpose{secretmodel.PurposeSeed}}})
	expect(t, e, nil)
	q := f.request
	q.Backup.Lease = lease
	if out, e := f.service.MarkReady(ctx, q, f.pkg, f.key); e != domaincore.ErrInvalidLease || !reflect.ValueOf(out).IsZero() {
		t.Fatal("Seed-only grant advanced wallet", e)
	}
	assertReadinessUnchanged(t, f)
}

type readinessCodecHook struct {
	walletports.SeedRecoveryPackageCodec
	once sync.Once
	hook func()
}

func (h *readinessCodecHook) Open(c context.Context, p walletmodel.LocalHDRecoveryPackage, i walletmodel.LocalHDBackupIdentity, k secretmodel.SecretBytes) (walletmodel.ImportedMnemonicMaterial, error) {
	m, e := h.SeedRecoveryPackageCodec.Open(c, p, i, k)
	if e == nil {
		h.once.Do(h.hook)
	}
	return m, e
}

func TestBackupReadinessRejectsChangesDuringVerification(t *testing.T) {
	for _, mode := range []string{"secret-version", "operation-version", "wallet-version", "lock"} {
		t.Run(mode, func(t *testing.T) {
			f := newReadinessFixture(t)
			ctx := context.Background()
			codec := &readinessCodecHook{SeedRecoveryPackageCodec: localhd.SeedRecoveryPackageCodec{}, hook: func() {
				if mode == "lock" {
					c, cancel := context.WithTimeout(ctx, 20*time.Millisecond)
					defer cancel()
					e := f.r.WalletLocker().Lock(c, f.request.Backup.Root.Ref)
					if !errors.Is(e, context.DeadlineExceeded) {
						t.Fatal("lock did not retain readiness work", e)
					}
					return
				}
				expect(t, f.store.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
					switch mode {
					case "secret-version":
						ref, _ := f.candidate.Root.Secret(secretmodel.SecretSeed)
						blob, v, e := tx.Secrets().Get(tx.Context(), ref)
						if e != nil {
							return e
						}
						_, e = tx.Secrets().Put(tx.Context(), ref, &v, blob)
						return e
					case "operation-version":
						op, e := tx.Operations().Get(tx.Context(), domaincore.OperationRef{Scope: domaincore.OperationScope{InstanceID: testInstance}, OperationID: f.request.CreationID})
						if e != nil {
							return e
						}
						old := op.Version
						op.Version++
						op.UpdatedAt = op.UpdatedAt.Add(time.Nanosecond)
						return tx.Operations().CompareAndSet(tx.Context(), old, op)
					default:
						w, e := tx.Wallets().Get(tx.Context(), f.request.Backup.Root.Ref)
						if e != nil {
							return e
						}
						old := w.Version
						w.Version++
						w.UpdatedAt = w.UpdatedAt.Add(time.Nanosecond)
						return tx.Wallets().CompareAndSet(tx.Context(), old, w)
					}
				}), nil)
			}}
			backups, e := wallet.NewLocalHDBackups(f.backupFixture.access, f.creation, codec, bip39mnemonic.BIP39MnemonicCodec{}, bip39mnemonic.Importer{}, localhd.RootDeriver{})
			expect(t, e, nil)
			s, e := wallet.NewLocalHDBackupReadiness(f.access, backups)
			expect(t, e, nil)
			if out, e := s.MarkReady(ctx, f.request, f.pkg, f.key); e == nil || !reflect.ValueOf(out).IsZero() {
				t.Fatal("changed source advanced wallet")
			}
			assertReadinessUnchanged(t, f)
		})
	}
}

type readinessFaultRuntime struct {
	wallet.BackupReadinessRuntime
	mode  string
	calls int
}

func (r *readinessFaultRuntime) WithinTransaction(c context.Context, fn func(storageports.TxPorts) error) error {
	r.calls++
	inject := r.calls == 2
	err := r.BackupReadinessRuntime.WithinTransaction(c, func(tx storageports.TxPorts) error {
		if e := fn(tx); e != nil {
			return e
		}
		if inject && r.mode != "unknown-committed" {
			return domaincore.ErrStorageFailure
		}
		return nil
	})
	if inject && r.mode != "rollback" {
		return domaincore.ErrCommitUnknown
	}
	return err
}

func TestBackupReadinessRollbackAndUnknownCommitReconciliation(t *testing.T) {
	for _, mode := range []string{"rollback", "unknown-rollback", "unknown-committed"} {
		t.Run(mode, func(t *testing.T) {
			f := newReadinessFixture(t)
			runtime := &readinessFaultRuntime{BackupReadinessRuntime: f.access, mode: mode}
			s, e := wallet.NewLocalHDBackupReadiness(runtime, f.backupFixture.service)
			expect(t, e, nil)
			out, e := s.MarkReady(context.Background(), f.request, f.pkg, f.key)
			want := error(domaincore.ErrCommitUnknown)
			if mode == "rollback" {
				want = domaincore.ErrStorageFailure
			}
			if !errors.Is(e, want) || !reflect.ValueOf(out).IsZero() {
				t.Fatal("unknown/rollback returned success", e)
			}
			if mode != "unknown-committed" {
				assertReadinessUnchanged(t, f)
				return
			}
			result, e := s.Inspect(context.Background(), f.request.Backup.Root.Ref, f.request.VerificationID)
			expect(t, e, nil)
			if result.Wallet.State != domaincore.WalletBackupReady {
				t.Fatal("known committed checkpoint lost")
			}
			replayed, e := s.MarkReady(context.Background(), f.request, f.pkg, f.key)
			expect(t, e, nil)
			if !reflect.DeepEqual(replayed, result) {
				t.Fatal("unknown commit retry repeated transition")
			}
		})
	}
}

func TestBackupReadinessSessionHasNoExportableCapability(t *testing.T) {
	f := newReadinessFixture(t)
	session, e := f.access.BeginBackupReadiness(context.Background(), f.request)
	expect(t, e, nil)
	copy := session.Candidate()
	copy.Root.Creation.Binding.KeyRef = "changed"
	if session.Candidate().Root.Creation.Binding.KeyRef == "changed" {
		t.Fatal("session public getter aliases state")
	}
	if raw, e := session.MarshalJSON(); e != domaincore.ErrSecretEncoding || raw != nil {
		t.Fatal("session serialized grant")
	}
	session.Close()
	session.Close()
	e = f.access.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error { return session.Check(tx) })
	if e == nil {
		t.Fatal("closed session authorized a write")
	}
}

func TestBackupReadinessConcurrentAttemptsNeverCreateTwoCheckpoints(t *testing.T) {
	f := newReadinessFixture(t)
	start := make(chan struct{})
	done := make(chan error, 2)
	for _, id := range []domaincore.OperationID{"verify-1", "verify-2"} {
		go func(id domaincore.OperationID) {
			<-start
			q := f.request
			q.VerificationID = id
			_, e := f.service.MarkReady(context.Background(), q, f.pkg, f.key)
			done <- e
		}(id)
	}
	close(start)
	success := 0
	for range 2 {
		if e := <-done; e == nil {
			success++
		} else if e != domaincore.ErrTransactionInUse && e != domaincore.ErrSecretInUse && e != domaincore.ErrVersionConflict && e != domaincore.ErrInvalidTransition && e != domaincore.ErrInvalidLease && e != domaincore.ErrIdempotencyConflict {
			t.Fatal("unexpected concurrent outcome", e)
		}
	}
	if success > 1 {
		t.Fatal("two attempts both advanced wallet")
	}
	if success == 0 {
		_, e := f.service.MarkReady(context.Background(), f.request, f.pkg, f.key)
		expect(t, e, nil)
	}
	expect(t, f.store.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error {
		v, e := tx.LocalHD().GetBackupVerification(tx.Context(), f.request.Backup.Root.Ref)
		if e != nil {
			return e
		}
		w, e := tx.Wallets().Get(tx.Context(), f.request.Backup.Root.Ref)
		if e != nil {
			return e
		}
		if w.Version != 3 || v.ReadyWalletVersion != 3 {
			t.Fatal("concurrency advanced more than once")
		}
		return nil
	}), nil)
}
