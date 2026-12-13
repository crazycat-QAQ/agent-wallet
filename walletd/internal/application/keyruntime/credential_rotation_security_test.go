//go:build linux || darwin

package keyruntime

import (
	"context"
	"fmt"
	requestauth "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/auth"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	storagemodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/storage"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"testing"
)

func TestCredentialAgentRepeatedScopeChangesKeepCurrentKey(t *testing.T) {
	f := newRotationFixture(t)
	ctx := context.Background()
	for i, scopes := range [][]string{
		{"transaction.prepare", "wallet.read"},
		{"address.derive", "wallet.read"},
		{"events.read", "wallet.read"},
	} {
		q := f.agentRequestWithScopes(t, fmt.Sprintf("scope-change-%d", i), f.agent, scopes)
		result, err := f.s.RotateAgent(ctx, q)
		if err != nil {
			t.Fatalf("authorized scope change %d rejected: %v", i+1, err)
		}
		if result.CredentialVersion != identitymodel.CredentialVersion(i+2) || result.BindingVersion != domaincore.StateVersion(i+2) || result.KeyID != publicCredential(f.agent).KeyID {
			t.Fatal("scope change lost current key or did not advance versions")
		}
	}
	noOp, err := f.s.RotateAgent(ctx, f.agentRequestWithScopes(t, "unchanged-scopes", f.agent, []string{"events.read", "wallet.read"}))
	zeroRotation(t, noOp, err)
	expect(t, err, domaincore.ErrInvalidArgument)
	// Keeping the active key for a changed scope is distinct from restoring a
	// key after it was replaced. The retired private key must remain unusable.
	next := authenticationPrivate(t, 91)
	_, err = f.s.RotateAgent(ctx, f.agentRequest(t, "replace-scope-key", next))
	expect(t, err, nil)
	result, err := f.s.RotateAgent(ctx, f.agentRequestWithScopes(t, "restore-retired-key", f.agent, []string{"wallet.read"}))
	zeroRotation(t, result, err)
	expect(t, err, domaincore.ErrInvalidArgument)
}

func TestCredentialConcurrentResolutionCannotReleaseReplacementBarrier(t *testing.T) {
	for _, committed := range []bool{false, true} {
		t.Run(fmt.Sprint(committed), func(t *testing.T) {
			credentialConcurrentResolution(t, committed)
		})
	}
}

func credentialConcurrentResolution(t *testing.T, committed bool) {
	t.Helper()
	f := newRotationFixture(t)
	ctx := context.Background()
	q := f.deviceRequest(t, "concurrent-device")
	ref := identitymodel.CredentialRotationRef{Scope: domaincore.OperationScope{InstanceID: testInstance}, OperationID: q.Body.OperationID}
	setRotationReplayStore(t, f.s, rotationCommitFault{UnitOfWork: f.store, target: ref, committed: false})
	_, err := f.s.RotateDevice(ctx, q)
	expect(t, err, domaincore.ErrCommitUnknown)
	setRotationReplayStore(t, f.s, f.store)
	other := *f.s
	other.store = f.store
	called := false
	// Interleave after the first resolver's final consistent read, without
	// sleeps: a second resolver clears the OLD barrier, then a new retry of
	// the same operation commits with an unknown outcome and a NEW barrier.
	f.s.store = uowFunc(func(c context.Context, fn func(storageports.TxPorts) error) error {
		if err := f.store.WithinTransaction(c, fn); err != nil {
			return err
		}
		if called {
			return nil
		}
		called = true
		confirmation := f.resolveRequest(t, "concurrent-confirmation", ref, identitymodel.PrincipalDevice, q.Authorization.Message.Header.BodyHash)
		resolved, err := other.Resolve(ctx, confirmation)
		expect(t, err, nil)
		if resolved.Applied {
			t.Fatal("rolled-back attempt reported committed")
		}
		fresh := f.deviceRequest(t, string(q.Body.OperationID))
		setRotationReplayStore(t, f.s, rotationCommitFault{UnitOfWork: f.store, target: ref, committed: committed})
		_, err = f.s.RotateDevice(ctx, fresh)
		expect(t, err, domaincore.ErrCommitUnknown)
		setRotationReplayStore(t, f.s, f.store)
		return nil
	})
	resolution := f.resolveRequest(t, "paused-resolution", ref, identitymodel.PrincipalDevice, q.Authorization.Message.Header.BodyHash)
	result, err := f.s.Resolve(ctx, resolution)
	if !called {
		t.Fatal("resolution interleaving was not exercised")
	}
	zeroRotation(t, result, err)
	expect(t, err, domaincore.ErrVersionConflict)
	_, err = f.r.InstanceLocker().Unseal(ctx, testInstance, unlockRequest(f.password, secretmodel.ScopeInstance))
	expect(t, err, domaincore.ErrCredentialRotationUncertain)
	f.s.store = f.store
	current := f.resolveRequest(t, "current-confirmation", ref, identitymodel.PrincipalDevice, q.Authorization.Message.Header.BodyHash)
	result, err = f.s.Resolve(ctx, current)
	expect(t, err, nil)
	if result.Applied != committed {
		t.Fatal("current confirmation reported the wrong commit outcome")
	}
	lease := unsealRuntime(t, f.r, f.password)
	h := openDevice(t, f.r, lease)
	h.Destroy()
}

func TestCredentialResolutionRejectsPendingSubjectKindMismatch(t *testing.T) {
	f := newRotationFixture(t)
	ctx := context.Background()
	q := f.deviceRequest(t, "kind-bound-device")
	ref := identitymodel.CredentialRotationRef{Scope: domaincore.OperationScope{InstanceID: testInstance}, OperationID: q.Body.OperationID}
	setRotationReplayStore(t, f.s, rotationCommitFault{UnitOfWork: f.store, target: ref, committed: false})
	_, err := f.s.RotateDevice(ctx, q)
	expect(t, err, domaincore.ErrCommitUnknown)
	setRotationReplayStore(t, f.s, f.store)
	wrong := f.resolveRequest(t, "wrong-kind-query", ref, identitymodel.PrincipalOwner, q.Authorization.Message.Header.BodyHash)
	result, err := f.s.Resolve(ctx, wrong)
	zeroRotation(t, result, err)
	expect(t, err, domaincore.ErrIdempotencyConflict)
	_, err = f.r.InstanceLocker().Unseal(ctx, testInstance, unlockRequest(f.password, secretmodel.ScopeInstance))
	expect(t, err, domaincore.ErrCredentialRotationUncertain)
	correct := f.resolveRequest(t, "correct-kind-query", ref, identitymodel.PrincipalDevice, q.Authorization.Message.Header.BodyHash)
	result, err = f.s.Resolve(ctx, correct)
	expect(t, err, nil)
	if result.Applied {
		t.Fatal("rolled-back rotation reported committed")
	}
}

type rotationEnvironmentTx struct{ storageports.TxPorts }

type rotationEnvironmentInstances struct {
	storageports.InstanceRepository
}

func (tx rotationEnvironmentTx) Instances() storageports.InstanceRepository {
	return rotationEnvironmentInstances{tx.TxPorts.Instances()}
}

func (r rotationEnvironmentInstances) Get(ctx context.Context, id domaincore.InstanceID) (storagemodel.InstanceMetadata, error) {
	v, err := r.InstanceRepository.Get(ctx, id)
	if err == nil {
		v.Environment = "other-environment"
	}
	return v, err
}

func TestCommittedCredentialRotationMustMatchInstanceEnvironment(t *testing.T) {
	for _, kind := range []identitymodel.PrincipalType{identitymodel.PrincipalOwner, identitymodel.PrincipalAgent, identitymodel.PrincipalDevice} {
		t.Run(string(kind), func(t *testing.T) {
			f := newRotationFixture(t)
			ctx := context.Background()
			next := authenticationPrivate(t, 93)
			var result identitymodel.CredentialRotationResult
			var err error
			switch kind {
			case identitymodel.PrincipalOwner:
				result, err = f.s.RotateOwner(ctx, f.ownerRequest(t, "environment-owner", next))
			case identitymodel.PrincipalAgent:
				result, err = f.s.RotateAgent(ctx, f.agentRequest(t, "environment-agent", next))
			case identitymodel.PrincipalDevice:
				result, err = f.s.RotateDevice(ctx, f.deviceRequest(t, "environment-device"))
			}
			expect(t, err, nil)
			expect(t, f.store.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
				record, err := tx.Rotations().Get(tx.Context(), result.Ref)
				if err != nil {
					return err
				}
				// First establish that signatures and durable operation/replay
				// links are valid. Only the instance environment changes below.
				key := publicCredential(f.owner).PublicKey
				if err = requestauth.VerifyCommittedRotation(tx.Context(), tx, record, key, f.s.codec, f.s.bodies, f.s.signatures, f.s.deviceSignatures); err != nil {
					return err
				}
				if err = requestauth.VerifyCommittedRotation(tx.Context(), rotationEnvironmentTx{tx}, record, key, f.s.codec, f.s.bodies, f.s.signatures, f.s.deviceSignatures); err == nil {
					t.Fatal("valid rotation proof from a different environment was accepted")
				}
				return nil
			}), nil)
		})
	}
}
