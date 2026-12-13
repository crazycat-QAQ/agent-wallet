//go:build linux || darwin

package keyruntime

import (
	"context"
	"errors"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"testing"
)

func TestInstanceIdentityInspectionKeepsSealedAndFollowsRotations(t *testing.T) {
	f := newRotationFixture(t)
	ctx := context.Background()
	expect(t, f.r.InstanceLocker().Seal(ctx, "instance-1"), nil)
	before, err := f.r.InspectIdentity(ctx)
	expect(t, err, nil)
	if before.OwnerCredentialVersion != 1 || before.Device.CredentialVersion != 1 {
		t.Fatal("wrong initial identity")
	}
	status, err := f.r.InstanceLocker().Status(ctx, "instance-1")
	expect(t, err, nil)
	if status.Unlocked {
		t.Fatal("inspection unlocked keys")
	}
	next := authenticationPrivate(t, 87)
	_, err = f.s.RotateOwner(ctx, f.ownerRequest(t, "inspect-owner", next))
	expect(t, err, nil)
	f.owner = next
	// The chain head still names Owner 1 until Owner 2's next command.
	after, err := f.r.InspectIdentity(ctx)
	expect(t, err, nil)
	if after.OwnerCredentialVersion != 2 || after.Device != before.Device || after.AuditKeyID != before.AuditKeyID {
		t.Fatal("inspection rejected or changed a legitimate Owner transition")
	}
	_, err = f.s.RotateDevice(ctx, f.deviceRequest(t, "inspect-device"))
	expect(t, err, nil)
	after, err = f.r.InspectIdentity(ctx)
	expect(t, err, nil)
	if after.Device.CredentialVersion != 2 || after.Device.DeviceID() != before.Device.DeviceID() || after.Device.KeyID == before.Device.KeyID || after.AuditKeyID != before.AuditKeyID {
		t.Fatal("inspection chose stale Device or Audit")
	}
	base := f.r.identity.store
	f.r.identity.store = badInspectionHeadStore{base}
	failed, err := f.r.InspectIdentity(ctx)
	if err == nil || failed != (identitymodel.InstanceIdentityStatus{}) {
		t.Fatal("invalid command head produced startup identity")
	}
	f.r.identity.store = base
	expect(t, f.r.Close(ctx), nil)
	failed, err = f.r.InspectIdentity(ctx)
	if !errors.Is(err, domaincore.ErrKeyRuntimeClosed) || failed != (identitymodel.InstanceIdentityStatus{}) {
		t.Fatal("closed runtime published identity")
	}
}

type badInspectionHeadStore struct{ storageports.UnitOfWork }

func (s badInspectionHeadStore) WithinTransaction(ctx context.Context, fn func(storageports.TxPorts) error) error {
	return s.UnitOfWork.WithinTransaction(ctx, func(tx storageports.TxPorts) error { return fn(badInspectionHeadTx{tx}) })
}

type badInspectionHeadTx struct{ storageports.TxPorts }

func (t badInspectionHeadTx) Replay() storageports.ReplayRepository {
	return badInspectionHeadRepo{t.TxPorts.Replay()}
}

type badInspectionHeadRepo struct{ storageports.ReplayRepository }

func (r badInspectionHeadRepo) GetOwnerHead(ctx context.Context, id domaincore.InstanceID) (identitymodel.CommandChainHead, error) {
	head, err := r.ReplayRepository.GetOwnerHead(ctx, id)
	head.CredentialVersion += 2
	return head, err
}
