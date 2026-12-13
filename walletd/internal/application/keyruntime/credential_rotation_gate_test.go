//go:build linux || darwin

package keyruntime

import (
	"context"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	protocolports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
	"testing"
	"time"
)

type rotationBlockingSigner struct {
	protocolports.IdentitySignatures
	started chan struct{}
	release chan struct{}
}

func (b rotationBlockingSigner) SignPeerEnvelope(c context.Context, seed secretmodel.SecretBytes, m identitymodel.PeerEnvelope) (identitymodel.SignedPeerEnvelope, error) {
	if e := seed.Use(func([]byte) error { close(b.started); <-b.release; return nil }); e != nil {
		return identitymodel.SignedPeerEnvelope{}, e
	}
	return b.IdentitySignatures.SignPeerEnvelope(c, seed, m)
}

func TestCredentialRotationDrainsInFlightSecretAndBlocksNewUnlocks(t *testing.T) {
	f := newRotationFixture(t)
	ctx := context.Background()
	lease := unsealRuntime(t, f.r, f.password)
	h := openDevice(t, f.r, lease)
	started, release := make(chan struct{}), make(chan struct{})
	released := false
	defer func() {
		if !released {
			close(release)
		}
	}()
	base := f.r.identity.signatures
	f.r.identity.signatures = rotationBlockingSigner{IdentitySignatures: base, started: started, release: release}
	signDone := make(chan error, 1)
	go func() { _, e := h.SignPeerEnvelope(ctx, deviceMessage(h.Identity())); signDone <- e }()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("sign did not enter secret use")
	}
	next := authenticationPrivate(t, 68)
	q := f.ownerRequest(t, "drained-owner", next)
	rotated := make(chan error, 1)
	go func() { _, e := f.s.RotateOwner(ctx, q); rotated <- e }()
	deadline := time.NewTimer(5 * time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	waiting := true
	for waiting {
		select {
		case <-deadline.C:
			t.Fatal("rotation did not freeze grants")
		case <-tick.C:
			f.r.cache.mu.Lock()
			waiting = f.r.cache.changes[instanceScope(testInstance)] == nil
			f.r.cache.mu.Unlock()
		}
	}
	_, e := f.r.InstanceLocker().Unseal(ctx, testInstance, unlockRequest(f.password, secretmodel.ScopeInstance))
	expect(t, e, domaincore.ErrSecretInUse)
	select {
	case e := <-rotated:
		t.Fatalf("rotation passed active secret use: %v", e)
	case <-time.After(30 * time.Millisecond):
	}
	close(release)
	released = true
	select {
	case e := <-signDone:
		if e == nil {
			t.Fatal("revoked in-flight signing returned success")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("secret use did not finish")
	}
	select {
	case e := <-rotated:
		expect(t, e, nil)
	case <-time.After(5 * time.Second):
		t.Fatal("rotation did not drain")
	}
	f.r.identity.signatures = base
	h.Destroy()
}
