//go:build linux || darwin

package keyruntime

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/entropy"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/keyderivation"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/password"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/localfs"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/sqlite"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	storagemodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/storage"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func emptyInitStore(t *testing.T) (*sqlite.Store, sqlite.Options) {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	expect(t, err, nil)
	opts := sqlite.Options{Directory: localfs.Options{Path: filepath.Join(dir, "instance"), DevelopmentMode: true}}
	s, err := sqlite.Open(context.Background(), opts)
	expect(t, err, nil)
	t.Cleanup(func() { expect(t, s.Close(context.Background()), nil) })
	return s, opts
}

func initRequest(t *testing.T) identitymodel.InstanceInitRequest {
	return identitymodel.InstanceInitRequest{InstanceInitParameters: identitymodel.InstanceInitParameters{InstanceID: testInstance, NodeRole: domaincore.RoleLocal, Environment: "test"}, OperationID: "init-1", Password: testSecret(t, "CANARY-initialization-password")}
}

func newInitializer(t *testing.T, store storageports.UnitOfWork) *InstanceInitialization {
	t.Helper()
	s, err := NewInstanceInitializer(store, entropy.System{}, password.Registry{})
	expect(t, err, nil)
	return s
}

func fastInitializer(t *testing.T, store storageports.UnitOfWork) (*InstanceInitialization, *protectorStub) {
	t.Helper()
	s := newInitializer(t, store)
	p := fixtureProtector()
	s.protectors = registryStub{p}
	// Test entropy matches the test-only unwrap primitive. Nothing like this is
	// configurable in the production bootstrap factory.
	s.entropy = entropyFunc(func(b []byte) (int, error) {
		for i := range b {
			b[i] = 7
		}
		return len(b), nil
	})
	p.unwrap = func(c context.Context, _ secretmodel.WrappedKeyMaterial, _ secretmodel.UnwrapKeyRequest) (secretmodel.SecretBytes, error) {
		if err := c.Err(); err != nil {
			return secretmodel.SecretBytes{}, err
		}
		return secretmodel.NewSecretBytes(bytes.Repeat([]byte{7}, 32))
	}
	return s, p
}

func readInitialization(t *testing.T, store storageports.UnitOfWork) (p initProgress, err error) {
	t.Helper()
	err = store.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error {
		var e error
		p, e = readInitProgress(tx.Context(), tx, testInstance)
		return e
	})
	return p, err
}

func zeroInit(t *testing.T, r identitymodel.InstanceInitResult) {
	t.Helper()
	if r != (identitymodel.InstanceInitResult{}) {
		t.Fatal("partial initialization result")
	}
}

func TestInstanceInitializationRealPrepareReplayAndRestart(t *testing.T) {
	for _, role := range []domaincore.NodeRole{domaincore.RoleLocal, domaincore.RolePolicy} {
		t.Run(string(role), func(t *testing.T) {
			store, opts := emptyInitStore(t)
			s := newInitializer(t, store)
			req := initRequest(t)
			req.NodeRole = role
			ctx := context.Background()
			result, err := s.Inspect(ctx, req.InstanceID)
			expect(t, err, domaincore.ErrNotFound)
			zeroInit(t, result)
			result, err = s.Prepare(ctx, req)
			expect(t, err, nil)
			if !result.KeyPrepared || result.OperationID != req.OperationID || result.InstanceState != domaincore.InstanceUninitialized || result.OperationState != domaincore.OperationRunning || result.DataKeyVersion != 1 || result.CredentialVersion != 1 {
				t.Fatal("key stage reported incorrect readiness")
			}
			before, err := readInitialization(t, store)
			expect(t, err, nil)
			if before.parent.OwnerPublicKeyVersion != 0 || before.parent.Version != 1 || before.operation.Version != 2 || len(before.operation.Result) != 0 {
				t.Fatal("identity initialized prematurely or secret result persisted")
			}
			expect(t, store.Close(ctx), nil)
			store, err = sqlite.Open(ctx, opts)
			expect(t, err, nil)
			defer store.Close(ctx)
			s = newInitializer(t, store)
			s.entropy = entropyFunc(func([]byte) (int, error) { t.Fatal("replay regenerated IDK"); return 0, nil })
			req.OperationID = "a-new-proposal-must-not-replace-original"
			replay, err := s.Prepare(ctx, req)
			expect(t, err, nil)
			if replay != result {
				t.Fatal("replay lost original operation")
			}
			after, err := readInitialization(t, store)
			expect(t, err, nil)
			expect(t, sameInitCheckpoint(before, after), nil)
			if !bytes.Equal(before.envelope.WrappedIDK.Ciphertext, after.envelope.WrappedIDK.Ciphertext) {
				t.Fatal("replay rewrote wrapper")
			}
			bad := req
			bad.Password = testSecret(t, "wrong-password")
			got, err := s.Prepare(ctx, bad)
			expect(t, err, domaincore.ErrSecretAuthentication)
			zeroInit(t, got)
			for _, mutate := range []func(*identitymodel.InstanceInitRequest){func(q *identitymodel.InstanceInitRequest) { q.Environment = "other" }, func(q *identitymodel.InstanceInitRequest) {
				if q.NodeRole == domaincore.RoleLocal {
					q.NodeRole = domaincore.RolePolicy
				} else {
					q.NodeRole = domaincore.RoleLocal
				}
			}} {
				q := req
				mutate(&q)
				got, err := s.Prepare(ctx, q)
				expect(t, err, domaincore.ErrIdempotencyConflict)
				zeroInit(t, got)
			}
			other := req
			other.InstanceID = "instance-2"
			_, err = s.Prepare(ctx, other)
			expect(t, err, domaincore.ErrScopeMismatch)
			runtime, err := NewKeyRuntime(store, entropy.System{}, keyderivation.HKDFSHA256{}, password.Registry{}, runtimeOptions())
			expect(t, err, nil)
			defer closeRuntime(t, runtime)
			_, err = runtime.InstanceLocker().Unseal(ctx, testInstance, unlockRequest(req.Password, secretmodel.ScopeInstance))
			expect(t, err, domaincore.ErrInvalidTransition)
			expect(t, store.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
				ops, err := tx.Operations().List(tx.Context(), storagemodel.OperationQuery{Scope: domaincore.OperationScope{InstanceID: testInstance}, Page: storagemodel.PageRequest{Limit: 100}})
				if err != nil {
					return err
				}
				if len(ops) != 1 {
					t.Fatal("duplicate init operations")
				}
				key := secretmodel.SecretKey{Scope: instanceScope(testInstance), Type: secretmodel.SecretDeviceAudit, LogicalKey: "device"}
				_, _, err = tx.Secrets().Get(tx.Context(), key)
				expect(t, err, domaincore.ErrNotFound)
				return nil
			}), nil)
			plaintext, err := (password.PasswordProtector{}).UnwrapKey(ctx, after.envelope.WrappedIDK, secretmodel.UnwrapKeyRequest{Password: req.Password, Context: wrapContext(after.parent, 1, secretmodel.ProtectorPassword)})
			expect(t, err, nil)
			defer plaintext.Destroy()
			for _, name := range []string{localfs.DatabaseFileName, localfs.DatabaseFileName + "-wal"} {
				raw, err := os.ReadFile(filepath.Join(opts.Directory.Path, name))
				if os.IsNotExist(err) && name != localfs.DatabaseFileName {
					continue
				}
				expect(t, err, nil)
				for _, secret := range []secretmodel.SecretBytes{req.Password, plaintext} {
					expect(t, secret.Use(func(p []byte) error {
						if bytes.Contains(raw, p) {
							t.Fatal("initialization plaintext in database")
						}
						return nil
					}), nil)
				}
			}
			if _, err = json.Marshal(req); err == nil {
				t.Fatal("password request serialized")
			}
			if strings.Contains(fmt.Sprintf("%+v", req), "CANARY-initialization-password") {
				t.Fatal("password formatting leak")
			}
		})
	}
}

type initFailTx struct {
	storageports.TxPorts
	ops storageports.OperationRepository
}

func (t initFailTx) Operations() storageports.OperationRepository { return t.ops }

type failInitOperation struct {
	storageports.OperationRepository
}

func (f failInitOperation) CompareAndSet(context.Context, domaincore.StateVersion, storagemodel.OperationRecord) error {
	return errors.New("CANARY-init-operation-write")
}

func TestInitializationFaultsPreserveCheckpointAndClearMaterial(t *testing.T) {
	for _, stage := range []string{"short", "entropy", "wrap", "unwrap", "wrong-key", "cancel", "panic", "operation-write"} {
		t.Run(stage, func(t *testing.T) {
			store, _ := emptyInitStore(t)
			s, p := fastInitializer(t, store)
			req := initRequest(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var scratch []byte
			var generated, verified secretmodel.SecretBytes
			s.entropy = entropyFunc(func(b []byte) (int, error) {
				scratch = b
				for i := range b {
					b[i] = 7
				}
				if stage == "short" {
					return 31, nil
				}
				if stage == "entropy" {
					return 32, errors.New("CANARY-entropy")
				}
				return 32, nil
			})
			wrap, unwrap := p.wrap, p.unwrap
			p.wrap = func(c context.Context, k secretmodel.SecretBytes, q secretmodel.WrapKeyRequest) (secretmodel.WrappedKeyMaterial, error) {
				generated = k
				if stage == "wrap" {
					return secretmodel.WrappedKeyMaterial{}, errors.New("CANARY-wrap")
				}
				if stage == "panic" {
					panic("init panic")
				}
				return wrap(c, k, q)
			}
			p.unwrap = func(c context.Context, w secretmodel.WrappedKeyMaterial, q secretmodel.UnwrapKeyRequest) (secretmodel.SecretBytes, error) {
				var e error
				verified, e = unwrap(c, w, q)
				if stage == "unwrap" {
					return verified, errors.New("CANARY-unwrap")
				}
				if stage == "wrong-key" {
					verified.Destroy()
					verified, _ = secretmodel.NewSecretBytes(bytes.Repeat([]byte{9}, 32))
				}
				if stage == "cancel" {
					cancel()
				}
				return verified, e
			}
			if stage == "operation-write" {
				s.store = uowFunc(func(c context.Context, fn func(storageports.TxPorts) error) error {
					return store.WithinTransaction(c, func(tx storageports.TxPorts) error { return fn(initFailTx{tx, failInitOperation{tx.Operations()}}) })
				})
			}
			func() {
				if stage == "panic" {
					defer func() {
						if recover() != "init panic" {
							t.Fatal("missing panic")
						}
					}()
				}
				r, err := s.Prepare(ctx, req)
				zeroInit(t, r)
				if err == nil {
					t.Fatal("fault succeeded")
				}
				if strings.Contains(err.Error(), "CANARY") {
					t.Fatal("raw error leaked")
				}
			}()
			if generated.Len() != 0 || verified.Len() != 0 || !bytes.Equal(scratch, make([]byte, 32)) {
				t.Fatal("temporary IDK not cleared")
			}
			progress, err := readInitialization(t, store)
			expect(t, err, nil)
			if progress.operation.State != domaincore.OperationPending || progress.keyVersion != 0 {
				t.Fatal("partial key-stage commit")
			}
			// Resume the same operation after a failed uncommitted candidate.
			resumed, _ := fastInitializer(t, store)
			result, err := resumed.Prepare(context.Background(), req)
			expect(t, err, nil)
			if result.OperationID != req.OperationID || !result.KeyPrepared {
				t.Fatal("did not resume original operation")
			}
		})
	}
}

func TestInitializationCommitUnknownAndPanicRecovery(t *testing.T) {
	for _, boundary := range []string{"claim", "key"} {
		for _, mode := range []string{"before", "after", "panic-before", "panic-after"} {
			t.Run(boundary+"/"+mode, func(t *testing.T) {
				store, opts := emptyInitStore(t)
				s, _ := fastInitializer(t, store)
				req := initRequest(t)
				calls := 0
				target := 1
				if boundary == "key" {
					target = 2
				}
				generated := 0
				source := s.entropy
				s.entropy = entropyFunc(func(b []byte) (int, error) { generated++; return source.Read(b) })
				s.store = uowFunc(func(c context.Context, fn func(storageports.TxPorts) error) error {
					calls++
					if calls != target {
						return store.WithinTransaction(c, fn)
					}
					if mode == "before" || mode == "panic-before" {
						_ = store.WithinTransaction(c, func(tx storageports.TxPorts) error {
							if err := fn(tx); err != nil {
								return err
							}
							if mode == "panic-before" {
								panic("commit panic")
							}
							return domaincore.ErrStorageFailure
						})
						return domaincore.ErrCommitUnknown
					}
					err := store.WithinTransaction(c, fn)
					if err != nil {
						return err
					}
					if mode == "panic-after" {
						panic("commit panic")
					}
					return domaincore.ErrCommitUnknown
				})
				func() {
					if strings.HasPrefix(mode, "panic") {
						defer func() {
							if recover() != "commit panic" {
								t.Fatal("missing commit panic")
							}
						}()
					}
					r, err := s.Prepare(context.Background(), req)
					expect(t, err, domaincore.ErrCommitUnknown)
					zeroInit(t, r)
				}()
				if boundary == "claim" && generated != 0 {
					t.Fatal("generated key after uncertain claim")
				}
				expect(t, store.Close(context.Background()), nil)
				store, err := sqlite.Open(context.Background(), opts)
				expect(t, err, nil)
				defer store.Close(context.Background())
				resume, _ := fastInitializer(t, store)
				committedKey := boundary == "key" && (mode == "after" || mode == "panic-after")
				if committedKey {
					resume.entropy = entropyFunc(func([]byte) (int, error) { t.Fatal("regenerated committed IDK"); return 0, nil })
				}
				progress, err := resume.Inspect(context.Background(), testInstance)
				if boundary == "claim" && (mode == "before" || mode == "panic-before") {
					expect(t, err, domaincore.ErrNotFound)
				} else {
					expect(t, err, nil)
					if progress.KeyPrepared != committedKey {
						t.Fatal("wrong durable checkpoint")
					}
				}
				result, err := resume.Prepare(context.Background(), req)
				expect(t, err, nil)
				if !result.KeyPrepared || result.OperationID != req.OperationID {
					t.Fatal("recovery changed operation")
				}
			})
		}
	}
}

func TestInitializationCompetingCandidateAndUnmanagedState(t *testing.T) {
	store, _ := emptyInitStore(t)
	s, p := fastInitializer(t, store)
	req := initRequest(t)
	wrap := p.wrap
	p.wrap = func(c context.Context, key secretmodel.SecretBytes, q secretmodel.WrapKeyRequest) (secretmodel.WrappedKeyMaterial, error) {
		other, _ := fastInitializer(t, store)
		competing := req
		competing.OperationID = "other-proposal"
		got, err := other.Prepare(c, competing)
		expect(t, err, nil)
		if got.OperationID != req.OperationID {
			t.Fatal("competitor replaced operation identity")
		}
		return wrap(c, key, q)
	}
	r, err := s.Prepare(context.Background(), req)
	expect(t, err, domaincore.ErrVersionConflict)
	zeroInit(t, r)
	progress, err := s.Inspect(context.Background(), testInstance)
	expect(t, err, nil)
	if !progress.KeyPrepared || progress.OperationID != req.OperationID {
		t.Fatal("winner lost")
	}
	unmanaged, _ := serviceStore(t)
	s, _ = fastInitializer(t, unmanaged)
	s.entropy = entropyFunc(func([]byte) (int, error) { t.Fatal("adopted unrelated metadata"); return 0, nil })
	_, err = s.Prepare(context.Background(), req)
	expect(t, err, domaincore.ErrAlreadyExists)
}

func TestInitializationSnapshotDetectsMissingPreparedKey(t *testing.T) {
	store, _ := emptyInitStore(t)
	s, _ := fastInitializer(t, store)
	req := initRequest(t)
	// Inject a repository view with a missing wrapper after the running checkpoint.
	_, err := s.Prepare(context.Background(), req)
	expect(t, err, nil)
	s.store = uowFunc(func(c context.Context, fn func(storageports.TxPorts) error) error {
		return store.WithinTransaction(c, func(tx storageports.TxPorts) error { return fn(missingInitKeyTx{tx}) })
	})
	s.entropy = entropyFunc(func([]byte) (int, error) { t.Fatal("regenerated missing prepared key"); return 0, nil })
	r, err := s.Prepare(context.Background(), req)
	if !errors.Is(err, domaincore.ErrStorageFailure) {
		t.Fatalf("got %v", err)
	}
	zeroInit(t, r)
}

type missingInitKeyTx struct{ storageports.TxPorts }

func (t missingInitKeyTx) InstanceKeys() storageports.InstanceKeyEnvelopeStore {
	return missingInitKeys{t.TxPorts.InstanceKeys()}
}

type missingInitKeys struct {
	storageports.InstanceKeyEnvelopeStore
}

func (m missingInitKeys) Get(context.Context, domaincore.InstanceID) (secretmodel.InstanceKeyEnvelope, domaincore.StateVersion, error) {
	return secretmodel.InstanceKeyEnvelope{}, 0, domaincore.ErrNotFound
}

func TestInitializerDoesNotResetCompletedIdentity(t *testing.T) {
	store, _ := emptyInitStore(t)
	s, _ := fastInitializer(t, store)
	req := initRequest(t)
	_, err := s.Prepare(context.Background(), req)
	expect(t, err, nil)
	// Only a test simulates the final atomic identity transition.
	expect(t, store.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error {
		parent, err := tx.Instances().Get(tx.Context(), testInstance)
		if err != nil {
			return err
		}
		expected := parent.Version
		parent.Version++
		parent.State = domaincore.InstanceInitialized
		parent.OwnerPublicKeyVersion = 1
		if err = tx.Instances().CompareAndSet(tx.Context(), expected, parent); err != nil {
			return err
		}
		op, err := tx.Operations().Get(tx.Context(), domaincore.OperationRef{Scope: domaincore.OperationScope{InstanceID: testInstance}, OperationID: req.OperationID})
		if err != nil {
			return err
		}
		expected = op.Version
		op.Version++
		op.State = domaincore.OperationSucceeded
		op.Result = []byte(`{"instanceId":"instance-1"}`)
		return tx.Operations().CompareAndSet(tx.Context(), expected, op)
	}), nil)
	s.entropy = entropyFunc(func([]byte) (int, error) { t.Fatal("regenerated initialized key"); return 0, nil })
	r, err := s.Prepare(context.Background(), req)
	expect(t, err, domaincore.ErrAlreadyExists)
	zeroInit(t, r)
	r, err = s.Inspect(context.Background(), testInstance)
	expect(t, err, nil)
	if r.InstanceState != domaincore.InstanceInitialized || r.OperationState != domaincore.OperationSucceeded || !r.KeyPrepared {
		t.Fatal("inspect lost completed state")
	}
}
