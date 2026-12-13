//go:build linux || darwin

package keyruntime

import (
	"context"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/entropy"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/sqlite"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"testing"
)

func TestCredentialRotatedOwnerAndDeviceSurviveRestart(t *testing.T) {
	f := newRotationFixture(t)
	ctx := context.Background()
	next := authenticationPrivate(t, 67)
	owner := f.ownerRequest(t, "restart-owner", next)
	_, e := f.s.RotateOwner(ctx, owner)
	expect(t, e, nil)
	f.owner = next
	device := f.deviceRequest(t, "restart-device")
	result, e := f.s.RotateDevice(ctx, device)
	expect(t, e, nil)
	expect(t, f.r.Close(ctx), nil)
	expect(t, f.store.Close(ctx), nil)
	store, e := sqlite.Open(ctx, f.options)
	expect(t, e, nil)
	t.Cleanup(func() { expect(t, store.Close(ctx), nil) })
	r, e := NewIdentityKeyRuntime(store, entropy.System{}, f.r.instances.deriver, f.r.instances.protectors, f.r.identity.cipher, f.r.identity.codec, f.r.identity.signatures, runtimeOptions(), domaincore.RoleLocal)
	expect(t, e, nil)
	t.Cleanup(func() { closeRuntime(t, r) })
	lease := unsealRuntime(t, r, f.password)
	h := openDevice(t, r, lease)
	if h.Identity().CredentialVersion != 2 || h.Identity().KeyID != result.KeyID {
		t.Fatal("restart selected obsolete Device key")
	}
	_, e = h.SignPeerEnvelope(ctx, deviceMessage(h.Identity()))
	expect(t, e, nil)
	h.Destroy()
	f.r, f.store = r, store
	f.s, e = NewCredentialRotationService(r)
	expect(t, e, nil)
	resolve := f.resolveRequest(t, "restart-resolve", result.Ref, identitymodel.PrincipalDevice, device.Authorization.Message.Header.BodyHash)
	resolved, e := f.s.Resolve(ctx, resolve)
	expect(t, e, nil)
	if resolved != result {
		t.Fatal("restart lost public rotation receipt")
	}
}
