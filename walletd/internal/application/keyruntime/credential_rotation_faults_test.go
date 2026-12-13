//go:build linux || darwin

package keyruntime

import (
	"context"
	"errors"
	"fmt"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"testing"
)

type rotationCommitFault struct {
	storageports.UnitOfWork
	target    identitymodel.CredentialRotationRef
	committed bool
}

func (s rotationCommitFault) WithinTransaction(c context.Context, fn func(storageports.TxPorts) error) error {
	written := false
	e := s.UnitOfWork.WithinTransaction(c, func(tx storageports.TxPorts) error {
		if e := fn(tx); e != nil {
			return e
		}
		_, e := tx.Rotations().Get(tx.Context(), s.target)
		if e == nil {
			written = true
			if !s.committed {
				return domaincore.ErrCommitUnknown
			}
		} else if !errors.Is(e, domaincore.ErrNotFound) {
			return e
		}
		return nil
	})
	if e != nil {
		return e
	}
	if written {
		return domaincore.ErrCommitUnknown
	}
	return nil
}

func TestCredentialRotationUnknownCommitRequiresCurrentOwnerReconciliation(t *testing.T) {
	for _, committed := range []bool{false, true} {
		t.Run(fmt.Sprint(committed), func(t *testing.T) {
			f := newRotationFixture(t)
			next := authenticationPrivate(t, 64)
			q := f.ownerRequest(t, "uncertain-owner", next)
			ref := identitymodel.CredentialRotationRef{Scope: domaincore.OperationScope{InstanceID: testInstance}, OperationID: q.Body.OperationID}
			setRotationReplayStore(t, f.s, rotationCommitFault{UnitOfWork: f.store, target: ref, committed: committed})
			r, e := f.s.RotateOwner(context.Background(), q)
			expect(t, e, domaincore.ErrCommitUnknown)
			if r != (identitymodel.CredentialRotationResult{}) {
				t.Fatal("unknown commit exposed success")
			}
			_, e = f.r.InstanceLocker().Unseal(context.Background(), testInstance, unlockRequest(f.password, secretmodel.ScopeInstance))
			expect(t, e, domaincore.ErrCredentialRotationUncertain)
			setRotationReplayStore(t, f.s, f.store)
			if committed {
				f.owner = next
			}
			resolve := f.resolveRequest(t, "resolve-uncertain", ref, identitymodel.PrincipalOwner, q.Authorization.Message.Header.BodyHash)
			r, e = f.s.Resolve(context.Background(), resolve)
			expect(t, e, nil)
			if r.Applied != committed {
				t.Fatal("unknown outcome not reconciled")
			}
			if !committed {
				fresh := f.ownerRequest(t, "uncertain-owner", next)
				r, e = f.s.RotateOwner(context.Background(), fresh)
				expect(t, e, nil)
				if !r.Applied {
					t.Fatal("confirmed rollback could not retry")
				}
				f.owner = next
			}
			lease := unsealRuntime(t, f.r, f.password)
			h := openDevice(t, f.r, lease)
			h.Destroy()
		})
	}
}

func TestCredentialDeviceRotationUnknownCommitExactRetryDoesNotRegenerate(t *testing.T) {
	f := newRotationFixture(t)
	q := f.deviceRequest(t, "uncertain-device")
	ref := identitymodel.CredentialRotationRef{Scope: domaincore.OperationScope{InstanceID: testInstance}, OperationID: q.Body.OperationID}
	setRotationReplayStore(t, f.s, rotationCommitFault{UnitOfWork: f.store, target: ref, committed: true})
	r, e := f.s.RotateDevice(context.Background(), q)
	expect(t, e, domaincore.ErrCommitUnknown)
	if r != (identitymodel.CredentialRotationResult{}) {
		t.Fatal("unknown Device outcome exposed")
	}
	setRotationReplayStore(t, f.s, f.store)
	q.Password = secretmodel.SecretBytes{}
	r, e = f.s.RotateDevice(context.Background(), q)
	expect(t, e, nil)
	if !r.Applied || r.CredentialVersion != 2 {
		t.Fatal("exact retry repeated Device rotation")
	}
	lease := unsealRuntime(t, f.r, f.password)
	h := openDevice(t, f.r, lease)
	if h.Identity().KeyID != r.KeyID {
		t.Fatal("reconciled Device differs")
	}
	h.Destroy()
}

type rotationWriteFaultTx struct {
	storageports.TxPorts
	panicInstead bool
}

type rotationWriteFaultRepo struct {
	storageports.CredentialRotationRepository
	panicInstead bool
}

func (tx rotationWriteFaultTx) Rotations() storageports.CredentialRotationRepository {
	return rotationWriteFaultRepo{tx.TxPorts.Rotations(), tx.panicInstead}
}

func (r rotationWriteFaultRepo) Create(c context.Context, v identitymodel.CredentialRotationRecord) error {
	if e := r.CredentialRotationRepository.Create(c, v); e != nil {
		return e
	}
	if r.panicInstead {
		panic("rotation test panic")
	}
	return errors.New(errorCanary)
}

func TestCredentialRotationPartialWritesRollbackWithoutActivatingCandidate(t *testing.T) {
	for _, kind := range []identitymodel.PrincipalType{identitymodel.PrincipalOwner, identitymodel.PrincipalAgent, identitymodel.PrincipalDevice} {
		t.Run(string(kind), func(t *testing.T) {
			f := newRotationFixture(t)
			next := authenticationPrivate(t, 65)
			var call func() (identitymodel.CredentialRotationResult, error)
			var ref identitymodel.CredentialRotationRef
			switch kind {
			case identitymodel.PrincipalOwner:
				q := f.ownerRequest(t, "rollback-owner", next)
				ref = identitymodel.CredentialRotationRef{Scope: domaincore.OperationScope{InstanceID: testInstance}, OperationID: q.Body.OperationID}
				call = func() (identitymodel.CredentialRotationResult, error) {
					return f.s.RotateOwner(context.Background(), q)
				}
			case identitymodel.PrincipalAgent:
				q := f.agentRequest(t, "rollback-agent", next)
				ref = identitymodel.CredentialRotationRef{Scope: domaincore.OperationScope{InstanceID: testInstance, WalletID: "a"}, OperationID: q.Body.OperationID}
				call = func() (identitymodel.CredentialRotationResult, error) {
					return f.s.RotateAgent(context.Background(), q)
				}
			case identitymodel.PrincipalDevice:
				q := f.deviceRequest(t, "rollback-device")
				ref = identitymodel.CredentialRotationRef{Scope: domaincore.OperationScope{InstanceID: testInstance}, OperationID: q.Body.OperationID}
				call = func() (identitymodel.CredentialRotationResult, error) {
					return f.s.RotateDevice(context.Background(), q)
				}
			}
			setRotationReplayStore(t, f.s, uowFunc(func(c context.Context, fn func(storageports.TxPorts) error) error {
				return f.store.WithinTransaction(c, func(tx storageports.TxPorts) error { return fn(rotationWriteFaultTx{TxPorts: tx}) })
			}))
			r, e := call()
			expect(t, e, domaincore.ErrReplayUnavailable)
			if r != (identitymodel.CredentialRotationResult{}) {
				t.Fatal("failure exposed a result")
			}
			expect(t, f.store.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error {
				c := tx.Context()
				_, e := tx.Rotations().Get(c, ref)
				expect(t, e, domaincore.ErrNotFound)
				h, e := tx.Replay().GetOwnerHead(c, testInstance)
				if e != nil {
					return e
				}
				if h.Sequence != 1 {
					t.Fatal("failed rotation consumed Owner chain")
				}
				o, e := tx.Identity().GetActiveOwner(c, testInstance)
				if e != nil {
					return e
				}
				if o.Ref.CredentialVersion != 1 {
					t.Fatal("failed rotation changed Owner")
				}
				if kind == identitymodel.PrincipalAgent {
					a, e := tx.Identity().GetActiveAgent(c, walletRef("a"))
					if e != nil {
						return e
					}
					if a.Ref.CredentialVersion != 1 {
						t.Fatal("failed rotation changed Agent")
					}
				}
				if kind == identitymodel.PrincipalDevice {
					_, _, e := tx.Secrets().Get(c, identitymodel.DeviceRotationSecret(testInstance, 2))
					expect(t, e, domaincore.ErrNotFound)
				}
				return nil
			}), nil)
			setRotationReplayStore(t, f.s, f.store)
			r, e = call()
			expect(t, e, nil)
			if !r.Applied {
				t.Fatal("rolled-back proof was consumed")
			}
		})
	}
}

func TestCredentialInvalidApprovalCannotRevokeExistingHandle(t *testing.T) {
	f := newRotationFixtureFor(t, true)
	lease := unsealRuntime(t, f.r, f.password)
	h := openDevice(t, f.r, lease)
	next := authenticationPrivate(t, 66)
	q := f.ownerRequest(t, "invalid-proof", next)
	q.NewOwnerProof.Signature[0] ^= 1
	r, e := f.s.RotateOwner(context.Background(), q)
	zeroRotation(t, r, e)
	_, e = h.SignPeerEnvelope(context.Background(), deviceMessage(h.Identity()))
	expect(t, e, nil)
	h.Destroy()
	d := f.deviceRequest(t, "bad-password")
	d.Password = testSecret(t, "wrong-password")
	r, e = f.s.RotateDevice(context.Background(), d)
	zeroRotation(t, r, e)
	a := f.agentRequest(t, "bad-binding", next)
	a.Body.ExpectedBindingVersion++ // No new Owner signature.
	r, e = f.s.RotateAgent(context.Background(), a)
	zeroRotation(t, r, e)
}

func TestCredentialStaleResolutionCannotReleaseLaterUncertainAttempt(t *testing.T) {
	f := newRotationFixture(t)
	ctx := context.Background()
	q := f.deviceRequest(t, "device-cycle")
	ref := identitymodel.CredentialRotationRef{Scope: domaincore.OperationScope{InstanceID: testInstance}, OperationID: q.Body.OperationID}
	setRotationReplayStore(t, f.s, rotationCommitFault{UnitOfWork: f.store, target: ref, committed: false})
	_, e := f.s.RotateDevice(ctx, q)
	expect(t, e, domaincore.ErrCommitUnknown)
	setRotationReplayStore(t, f.s, f.store)
	oldResolution := f.resolveRequest(t, "old-resolution", ref, identitymodel.PrincipalDevice, q.Authorization.Message.Header.BodyHash)
	result, e := f.s.Resolve(ctx, oldResolution)
	expect(t, e, nil)
	if result.Applied {
		t.Fatal("rolled back rotation reported applied")
	}
	fresh := f.deviceRequest(t, "device-cycle")
	setRotationReplayStore(t, f.s, rotationCommitFault{UnitOfWork: f.store, target: ref, committed: true})
	_, e = f.s.RotateDevice(ctx, fresh)
	expect(t, e, domaincore.ErrCommitUnknown)
	setRotationReplayStore(t, f.s, f.store)
	_, e = f.s.Resolve(ctx, oldResolution)
	expect(t, e, domaincore.ErrVersionConflict)
	_, e = f.r.InstanceLocker().Unseal(ctx, testInstance, unlockRequest(f.password, secretmodel.ScopeInstance))
	expect(t, e, domaincore.ErrCredentialRotationUncertain)
	current := f.resolveRequest(t, "current-resolution", ref, identitymodel.PrincipalDevice, fresh.Authorization.Message.Header.BodyHash)
	result, e = f.s.Resolve(ctx, current)
	expect(t, e, nil)
	if !result.Applied {
		t.Fatal("current resolution missed commit")
	}
}
