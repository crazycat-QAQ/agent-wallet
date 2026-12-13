//go:build linux || darwin

package keyruntime

import (
	"context"
	"errors"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/entropy"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	storagemodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/storage"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"testing"
	"time"
)

// Simulates the v5 SEMANTIC checkpoint: real encrypted identity and init history,
// with no credential rows or bootstrap marker. The SQL upgrade itself has a
// separate real v5-catalogue test in sqlite. No compatibility flag ships.
type legacyCredentialTx struct{ storageports.TxPorts }

func (t legacyCredentialTx) Identity() storageports.IdentityRepository {
	return legacyCredentialRepo{t.TxPorts.Identity()}
}

func (t legacyCredentialTx) Idempotency() storageports.IdempotencyRepository {
	return legacyCredentialIdempotency{t.TxPorts.Idempotency()}
}

type legacyCredentialRepo struct {
	storageports.IdentityRepository
}

func (r legacyCredentialRepo) GetOwner(context.Context, identitymodel.OwnerCredentialRef) (identitymodel.OwnerCredential, error) {
	return identitymodel.OwnerCredential{}, domaincore.ErrNotFound
}

func (r legacyCredentialRepo) GetDevice(context.Context, identitymodel.DeviceCredentialRef) (identitymodel.DeviceCredential, error) {
	return identitymodel.DeviceCredential{}, domaincore.ErrNotFound
}

func (r legacyCredentialRepo) CreateOwner(context.Context, identitymodel.OwnerCredential) error {
	return nil
}

func (r legacyCredentialRepo) CreateDevice(context.Context, identitymodel.DeviceCredential) error {
	return nil
}

type legacyCredentialIdempotency struct {
	storageports.IdempotencyRepository
}

func (r legacyCredentialIdempotency) Get(ctx context.Context, ref storagemodel.IdempotencyRef) (storagemodel.IdempotencyRecord, error) {
	if ref.CallerID == "identity-credential-bootstrap" {
		return storagemodel.IdempotencyRecord{}, domaincore.ErrNotFound
	}
	return r.IdempotencyRepository.Get(ctx, ref)
}

func (r legacyCredentialIdempotency) CreateOrGet(ctx context.Context, v storagemodel.IdempotencyRecord) (storagemodel.IdempotencyRecord, error) {
	if v.Ref.CallerID == "identity-credential-bootstrap" {
		return v, nil
	}
	return r.IdempotencyRepository.CreateOrGet(ctx, v)
}

func legacyCredentialFixture(t *testing.T, store storageports.UnitOfWork) (*InstanceIdentityInitialization, identitymodel.InstanceIdentityInitRequest) {
	t.Helper()
	view := uowFunc(func(ctx context.Context, fn func(storageports.TxPorts) error) error {
		return store.WithinTransaction(ctx, func(tx storageports.TxPorts) error { return fn(legacyCredentialTx{tx}) })
	})
	s := identityInitializer(t, view, true)
	req := identityInitRequest(t, s)
	_, err := s.Initialize(context.Background(), req)
	expect(t, err, nil)
	s.store = store
	s.prepare.store = store
	return s, req
}

func TestInitialCredentialsLegacyImportAndUnsealShareAtomicCheckpoint(t *testing.T) {
	for _, route := range []string{"registrar", "unseal", "init-replay"} {
		t.Run(route, func(t *testing.T) {
			store, _ := emptyInitStore(t)
			s, req := legacyCredentialFixture(t, store)
			before, err := s.read(context.Background(), testInstance)
			expect(t, err, nil)
			registrar, err := NewInitialCredentialRegistrar(store, s.intentCodec, s.signatures)
			expect(t, err, nil)
			switch route {
			case "registrar":
				expect(t, registrar.Ensure(context.Background(), testInstance), nil)
			case "init-replay":
				_, err = s.Initialize(context.Background(), req)
				expect(t, err, nil)
			case "unseal":
				r, err := NewIdentityKeyRuntime(store, entropy.System{}, s.deriver, s.protectors, s.cipher, s.intentCodec, s.signatures, runtimeOptions(), domaincore.RoleLocal)
				expect(t, err, nil)
				defer closeRuntime(t, r)
				h := openDevice(t, r, unsealRuntime(t, r, req.Password))
				signed, err := h.SignPeerEnvelope(context.Background(), deviceMessage(h.Identity()))
				expect(t, err, nil)
				expect(t, s.signatures.VerifyPeerEnvelope(context.Background(), h.Identity().PublicKey, signed), nil)
			}
			expect(t, registrar.Ensure(context.Background(), testInstance), nil)
			after, err := s.read(context.Background(), testInstance)
			expect(t, err, nil)
			expect(t, sameIdentityCheckpoint(before, after), nil)
			expect(t, store.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error {
				owner, e := tx.Identity().GetActiveOwner(tx.Context(), testInstance)
				if e != nil {
					return e
				}
				if owner.Key.PublicKey != req.Intent.OwnerPublicKey || owner.Ref.CredentialVersion != 1 {
					t.Fatal("wrong imported Owner")
				}
				device, e := tx.Identity().GetActiveDevice(tx.Context(), identitymodel.DeviceSubjectRef{InstanceID: testInstance, DeviceID: deviceIdentity(before).DeviceID()})
				if e != nil {
					return e
				}
				if device.Key.PublicKey != before.identity.DevicePublicKey || device.SecretRef != before.identity.DeviceSecret() {
					t.Fatal("wrong imported Device")
				}
				return nil
			}), nil)
		})
	}
}

func TestInitialCredentialEnsureNeverReactivatesRevokedIdentity(t *testing.T) {
	for _, kind := range []string{"owner", "device"} {
		t.Run(kind, func(t *testing.T) {
			r, store, req, _ := deviceRuntimeFixture(t, false, domaincore.RoleLocal)
			h := openDevice(t, r, unsealRuntime(t, r, req.Password))
			expect(t, store.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error {
				if kind == "owner" {
					v, e := tx.Identity().GetActiveOwner(tx.Context(), testInstance)
					if e != nil {
						return e
					}
					v.Status = identitymodel.CredentialRevoked
					v.Version++
					v.UpdatedAt = v.UpdatedAt.Add(time.Nanosecond)
					return tx.Identity().CompareAndSetOwner(tx.Context(), 1, v)
				}
				v, e := tx.Identity().GetActiveDevice(tx.Context(), identitymodel.DeviceSubjectRef{InstanceID: testInstance, DeviceID: h.Identity().DeviceID()})
				if e != nil {
					return e
				}
				v.Status = identitymodel.CredentialRevoked
				v.Version++
				v.UpdatedAt = v.UpdatedAt.Add(time.Nanosecond)
				return tx.Identity().CompareAndSetDevice(tx.Context(), 1, v)
			}), nil)
			registrar, err := NewInitialCredentialRegistrar(store, r.identity.codec, r.identity.signatures)
			expect(t, err, nil)
			expect(t, registrar.Ensure(context.Background(), testInstance), nil)
			got, err := h.SignPeerEnvelope(context.Background(), deviceMessage(h.Identity()))
			noDeviceSignature(t, got, err)
			status, err := r.InstanceLocker().Status(context.Background(), testInstance)
			expect(t, err, nil)
			if status.Unlocked {
				t.Fatal("revoked identity kept root grant")
			}
			lease, err := r.InstanceLocker().Unseal(context.Background(), testInstance, unlockRequest(req.Password, secretmodel.ScopeInstance))
			if err == nil || lease != (secretmodel.InstanceUnlockLease{}) {
				t.Fatal("revoked identity unlocked")
			}
		})
	}
}

type credentialWriteFaultTx struct{ storageports.TxPorts }

func (t credentialWriteFaultTx) Identity() storageports.IdentityRepository {
	return credentialWriteFaultRepo{t.TxPorts.Identity()}
}

type credentialWriteFaultRepo struct {
	storageports.IdentityRepository
}

func (r credentialWriteFaultRepo) CreateDevice(context.Context, identitymodel.DeviceCredential) error {
	return errors.New("CANARY-device-credential-write")
}

func TestInitialCredentialRegistrationFaultsAndUnknownCommit(t *testing.T) {
	for _, mode := range []string{"device-write", "unknown-before", "unknown-after"} {
		t.Run(mode, func(t *testing.T) {
			store, _ := emptyInitStore(t)
			s, _ := legacyCredentialFixture(t, store)
			fault := uowFunc(func(ctx context.Context, fn func(storageports.TxPorts) error) error {
				err := store.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
					if mode == "device-write" {
						return fn(credentialWriteFaultTx{tx})
					}
					if e := fn(tx); e != nil {
						return e
					}
					if mode == "unknown-before" {
						return domaincore.ErrCommitUnknown
					}
					return nil
				})
				if err == nil && mode == "unknown-after" {
					return domaincore.ErrCommitUnknown
				}
				return err
			})
			registrar, err := NewInitialCredentialRegistrar(fault, s.intentCodec, s.signatures)
			expect(t, err, nil)
			err = registrar.Ensure(context.Background(), testInstance)
			if mode == "device-write" {
				expect(t, err, domaincore.ErrStorageFailure)
			} else {
				expect(t, err, domaincore.ErrCommitUnknown)
			}
			expect(t, store.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error {
				_, e := tx.Identity().GetActiveOwner(tx.Context(), testInstance)
				if mode == "unknown-after" {
					return e
				}
				expect(t, e, domaincore.ErrNotFound)
				_, e = tx.Idempotency().Get(tx.Context(), credentialBootstrapRef(testInstance))
				expect(t, e, domaincore.ErrNotFound)
				return nil
			}), nil)
			retry, err := NewInitialCredentialRegistrar(store, s.intentCodec, s.signatures)
			expect(t, err, nil)
			expect(t, retry.Ensure(context.Background(), testInstance), nil)
		})
	}
}

type missingRegisteredOwnerTx struct {
	storageports.TxPorts
	creates *int
}

func (t missingRegisteredOwnerTx) Identity() storageports.IdentityRepository {
	return missingRegisteredOwnerRepo{t.TxPorts.Identity(), t.creates}
}

type missingRegisteredOwnerRepo struct {
	storageports.IdentityRepository
	creates *int
}

func (r missingRegisteredOwnerRepo) GetOwner(context.Context, identitymodel.OwnerCredentialRef) (identitymodel.OwnerCredential, error) {
	return identitymodel.OwnerCredential{}, domaincore.ErrNotFound
}

func (r missingRegisteredOwnerRepo) CreateOwner(ctx context.Context, v identitymodel.OwnerCredential) error {
	*r.creates++
	return r.IdentityRepository.CreateOwner(ctx, v)
}

func TestInitialCredentialMarkerPreventsRepairOfMissingCredential(t *testing.T) {
	r, store, _, _ := deviceRuntimeFixture(t, false, domaincore.RoleLocal)
	creates := 0
	view := uowFunc(func(ctx context.Context, fn func(storageports.TxPorts) error) error {
		return store.WithinTransaction(ctx, func(tx storageports.TxPorts) error { return fn(missingRegisteredOwnerTx{tx, &creates}) })
	})
	registrar, err := NewInitialCredentialRegistrar(view, r.identity.codec, r.identity.signatures)
	expect(t, err, nil)
	expect(t, registrar.Ensure(context.Background(), testInstance), domaincore.ErrStorageFailure)
	if creates != 0 {
		t.Fatal("missing credential silently recreated")
	}
}
