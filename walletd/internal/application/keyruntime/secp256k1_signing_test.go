//go:build linux || darwin

package keyruntime

import (
	"context"
	"testing"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/localhd"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/signing"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	signingmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/signing"
	walletmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
)

// Real crypto plus TEST-ONLY approval/gate/activation, never production policy.
type actualSignerObserver struct {
	calls     int
	execution signingmodel.Execution
	afterSign func()
}

func (s *actualSignerObserver) SignApprovedPlan(c context.Context, root walletmodel.RootKeyHandle, execution signingmodel.Execution) (signingmodel.SignatureResult, error) {
	s.calls++
	s.execution = execution
	result, err := (localhd.Secp256k1Signer{}).SignApprovedPlan(c, root, execution)
	if err == nil && s.afterSign != nil {
		s.afterSign()
	}
	return result, err
}

func TestSecp256k1SigningWithEncryptedWalletAndCommittedGate(t *testing.T) {
	f := newSigningCryptoFixture(t, true)
	algorithm := &actualSignerObserver{}
	service, err := signing.NewLocalHD(f.source, f.gate, f.runtimePort, algorithm)
	expect(t, err, nil)
	bad := f.request
	bad.Input.SigningDigest[0] ^= 1
	result, err := service.SignApprovedPlan(context.Background(), bad)
	if err != domaincore.ErrSigningInputMismatch || result != (signingmodel.SignatureResult{}) || f.gate.calls != 0 || f.observer.calls != 0 || algorithm.calls != 0 {
		t.Fatal("unapproved digest reached real signing")
	}
	result, err = service.SignApprovedPlan(context.Background(), f.request)
	expect(t, err, nil)
	if result.ValidateFor(f.request.Input) != nil || algorithm.calls != 1 || f.gate.calls != 1 || f.observer.calls != 1 {
		t.Fatal("actual signing bypassed gate/runtime")
	}
	expect(t, (localhd.Secp256k1Signer{}).Verify(context.Background(), f.request.Input.SigningDigest, result.PublicKey, result.Signature), nil)
	awaitApprovedClear(t, f.observer.root.Cleared())
	awaitApprovedClear(t, f.observer.seed.Cleared())
	if algorithm.execution.Check(context.Background()) == nil {
		t.Fatal("execution survived synchronous signature")
	}
	f.runtime.cache.mu.Lock()
	borrows, inflight := f.runtime.cache.borrows, f.runtime.cache.inflight
	f.runtime.cache.mu.Unlock()
	if borrows != 0 || inflight != 0 {
		t.Fatal("actual crypto retained secret ownership")
	}
	again, err := service.SignApprovedPlan(context.Background(), f.request)
	if err != domaincore.ErrSigningUncertain || again != (signingmodel.SignatureResult{}) || algorithm.calls != 1 {
		t.Fatal("duplicate request produced a second actual signature")
	}
}

func TestSecp256k1SignatureDiscardedWhenAuthorizationChangesAfterSigning(t *testing.T) {
	f := newSigningCryptoFixture(t, true)
	algorithm := &actualSignerObserver{afterSign: func() {
		f.gate.mu.Lock()
		f.gate.invalid = true
		f.gate.mu.Unlock()
	}}
	service, err := signing.NewLocalHD(f.source, f.gate, f.runtimePort, algorithm)
	expect(t, err, nil)
	result, err := service.SignApprovedPlan(context.Background(), f.request)
	if err != domaincore.ErrSigningUncertain || result != (signingmodel.SignatureResult{}) || algorithm.calls != 1 || f.gate.commit.SigningAttemptID == "" {
		t.Fatal("late revoked signature escaped or gate evidence disappeared")
	}
	awaitApprovedClear(t, f.observer.root.Cleared())
	awaitApprovedClear(t, f.observer.seed.Cleared())
	if algorithm.execution.Check(context.Background()) == nil {
		t.Fatal("execution remained usable")
	}
}
