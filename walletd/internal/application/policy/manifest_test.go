package policy_test

import (
	"context"
	"crypto/ed25519"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	identityadapter "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/identity"
	policyapp "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/policy"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	policymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/policy"
	protocolports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
	"github.com/crazycat-QAQ/agent-wallet/walletd/tests/policyvectors"
)

func fixture(t testing.TB) (*canonicalcbor.PolicyManifestCodec, *identityadapter.PolicySignatures, policymodel.SignedManifest, policyapp.Authority, time.Time) {
	t.Helper()
	c, _ := canonicalcbor.NewPolicyManifestCodec()
	s, _ := identityadapter.NewPolicySignatures(c)
	signed := policyvectors.Load(t)[0].Signed(t)
	f := signed.Manifest.Fields()
	at := time.UnixMilli(int64(f.NotBefore) + 1000).UTC()
	key := identitymodel.IdentityPublicKey(policyvectors.Hex(t, policyvectors.OwnerPublicHex))
	a := policyapp.Authority{Head: policymodel.Head{Scope: f.Scope}, Owner: identitymodel.OwnerCredential{Ref: identitymodel.OwnerCredentialRef{InstanceID: f.Scope.Wallet.InstanceID, CredentialVersion: f.OwnerCredentialVersion}, Key: identitymodel.CredentialKey{PublicKey: key, KeyID: identitymodel.IdentityKeyID(key)}, Status: identitymodel.CredentialActive, RecordVersion: domaincore.RecordVersion{Version: 1, CreatedAt: at.Add(-time.Hour), UpdatedAt: at.Add(-time.Hour)}}}
	return c, s, signed, a, at
}

func TestManifestVerifierTrustedScopeOwnerAndVersionHistory(t *testing.T) {
	c, s, signed, a, at := fixture(t)
	v, err := policyapp.NewManifestVerifier(c, s, func() time.Time { return at })
	if err != nil {
		t.Fatal(err)
	}
	got, err := v.Verify(context.Background(), signed, a)
	if err != nil || got.Transition != policymodel.Genesis || got.Hash == (policymodel.ManifestHash{}) {
		t.Fatal(got, err)
	}
	a.Head.Version, a.Head.Hash = 1, got.Hash
	if retry, err := v.Verify(context.Background(), signed, a); err != nil || retry.Transition != policymodel.Unchanged {
		t.Fatal(retry, err)
	}
	second := policyvectors.Load(t)[3].Signed(t)
	if next, err := v.Verify(context.Background(), second, a); err != nil || next.Transition != policymodel.Advance {
		t.Fatal(next, err)
	}
	cases := map[string]func(*policyapp.Authority){
		"other environment": func(a *policyapp.Authority) { a.Head.Scope.Environment = "prod" }, "other instance": func(a *policyapp.Authority) { a.Head.Scope.Wallet.InstanceID = "other" }, "other wallet": func(a *policyapp.Authority) { a.Head.Scope.Wallet.WalletID = "other" }, "other key": func(a *policyapp.Authority) { a.Head.Scope.KeyRef = "other" },
		"foreign Owner registry": func(a *policyapp.Authority) { a.Owner.Ref.InstanceID = "other" }, "revoked Owner": func(a *policyapp.Authority) { a.Owner.Status = identitymodel.CredentialRevoked }, "suspended Owner": func(a *policyapp.Authority) { a.Owner.Status = identitymodel.CredentialSuspended }, "candidate Owner": func(a *policyapp.Authority) { a.Owner.Status = identitymodel.CredentialCandidate }, "rotated Owner": func(a *policyapp.Authority) { a.Owner.Ref.CredentialVersion++ },
		"replacement Owner key": func(a *policyapp.Authority) {
			a.Owner.Key.PublicKey = identitymodel.IdentityPublicKey(policyvectors.Hex(t, policyvectors.AgentPublicHex))
			a.Owner.Key.KeyID = identitymodel.IdentityKeyID(a.Owner.Key.PublicKey)
		},
		"conflicting history": func(a *policyapp.Authority) { a.Head.Hash[0] ^= 1 }, "history already ahead": func(a *policyapp.Authority) { a.Head.Version++ }, "unknown history": func(a *policyapp.Authority) { a.Head = policymodel.Head{} }, "corrupt credential": func(a *policyapp.Authority) { a.Owner.RecordVersion.Version = 0 },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			bad := a
			mutate(&bad)
			got, err := v.Verify(context.Background(), signed, bad)
			if err == nil || got != (policyapp.Verification{}) {
				t.Fatal("trusted snapshot mismatch accepted", got, err)
			}
		})
	}
	// Even a legitimately re-signed proposal cannot fork the same version.
	f := signed.Manifest.Fields()
	f.Rules.TransactionCount++
	changed, _ := policymodel.NewManifest(f)
	hash, _ := c.HashManifest(changed)
	private := ed25519.NewKeyFromSeed(policyvectors.Hex(t, policyvectors.OwnerSeedHex))
	fork := policymodel.SignedManifest{Manifest: changed, Signature: identitymodel.MessageSignature(ed25519.Sign(private, hash[:]))}
	if got, err := v.Verify(context.Background(), fork, a); err != domaincore.ErrVersionConflict || got != (policyapp.Verification{}) {
		t.Fatal("signed same-version fork accepted", got, err)
	}
}

type signatureFault struct {
	protocolports.PolicyManifestSignatures
	call func() error
}

func (s signatureFault) VerifyPolicyManifest(context.Context, identitymodel.IdentityPublicKey, policymodel.SignedManifest) error {
	return s.call()
}

type hashFault struct {
	protocolports.PolicyManifestCodec
	call func() (policymodel.ManifestHash, error)
}

func (c hashFault) HashManifest(policymodel.Manifest) (policymodel.ManifestHash, error) {
	return c.call()
}

func TestManifestVerifierFaultsCancellationAndExpiry(t *testing.T) {
	c, s, signed, a, at := fixture(t)
	for name, offset := range map[string]time.Duration{"before": -2 * time.Second, "expiry": 24*time.Hour - time.Second} {
		t.Run(name, func(t *testing.T) {
			v, _ := policyapp.NewManifestVerifier(c, s, func() time.Time { return at.Add(offset) })
			if got, err := v.Verify(context.Background(), signed, a); err != domaincore.ErrAuthorizationDenied || got != (policyapp.Verification{}) {
				t.Fatal(got, err)
			}
		})
	}
	v, _ := policyapp.NewManifestVerifier(c, s, func() time.Time { return time.UnixMilli(int64(signed.Manifest.Fields().NotBefore)).UTC() })
	if _, err := v.Verify(context.Background(), signed, a); err != nil {
		t.Fatal("inclusive start rejected", err)
	}
	for name, next := range map[string]time.Time{"expires while verifying": time.UnixMilli(int64(signed.Manifest.Fields().ExpiresAt)).UTC(), "clock back": at.Add(-time.Millisecond), "invalid clock": {}} {
		t.Run(name, func(t *testing.T) {
			calls := 0
			v, _ := policyapp.NewManifestVerifier(c, s, func() time.Time {
				calls++
				if calls == 1 {
					return at
				}
				return next
			})
			if got, err := v.Verify(context.Background(), signed, a); err == nil || got != (policyapp.Verification{}) {
				t.Fatal(got, err)
			}
		})
	}
	for _, failure := range []error{errors.New("PRIVATE-DEPENDENCY-DIAGNOSTIC"), domaincore.ErrIdentityOperationFailed, domaincore.ErrIdentityUnavailable} {
		t.Run(failure.Error(), func(t *testing.T) {
			v, _ := policyapp.NewManifestVerifier(c, signatureFault{s, func() error { return failure }}, func() time.Time { return at })
			got, err := v.Verify(context.Background(), signed, a)
			if err != domaincore.ErrAuthorizationUnavailable || got != (policyapp.Verification{}) {
				t.Fatal(got, err)
			}
		})
	}
	for _, failure := range []error{nil, errors.New("PRIVATE-CODEC-DIAGNOSTIC")} {
		v, _ := policyapp.NewManifestVerifier(hashFault{c, func() (policymodel.ManifestHash, error) { return policymodel.ManifestHash{}, failure }}, s, func() time.Time { return at })
		if got, err := v.Verify(context.Background(), signed, a); err != domaincore.ErrAuthorizationUnavailable || got != (policyapp.Verification{}) {
			t.Fatal(got, err)
		}
	}
	for _, stage := range []string{"before", "signature", "hash", "clock"} {
		t.Run("cancel "+stage, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var signatures protocolports.PolicyManifestSignatures = s
			var codec protocolports.PolicyManifestCodec = c
			clockCalls := 0
			now := func() time.Time {
				clockCalls++
				if stage == "clock" && clockCalls == 2 {
					cancel()
				}
				return at
			}
			if stage == "before" {
				cancel()
			}
			if stage == "signature" {
				signatures = signatureFault{s, func() error { cancel(); return nil }}
			}
			if stage == "hash" {
				codec = hashFault{c, func() (policymodel.ManifestHash, error) {
					h, e := c.HashManifest(signed.Manifest)
					cancel()
					return h, e
				}}
			}
			v, _ := policyapp.NewManifestVerifier(codec, signatures, now)
			if got, err := v.Verify(ctx, signed, a); err != context.Canceled || got != (policyapp.Verification{}) {
				t.Fatal(got, err)
			}
		})
	}
	v, _ = policyapp.NewManifestVerifier(c, signatureFault{s, func() error { panic("PRIVATE-PANIC") }}, func() time.Time { return at })
	if got, err := v.Verify(context.Background(), signed, a); err != domaincore.ErrAuthorizationUnavailable || got != (policyapp.Verification{}) {
		t.Fatal(got, err)
	}
	if got, err := v.Verify(nil, signed, a); err != domaincore.ErrInvalidArgument || got != (policyapp.Verification{}) {
		t.Fatal(got, err)
	}
	var nilCodec *canonicalcbor.PolicyManifestCodec
	var nilSigs *identityadapter.PolicySignatures
	if _, err := policyapp.NewManifestVerifier(nilCodec, s, time.Now); err == nil {
		t.Fatal("typed nil codec")
	}
	if _, err := policyapp.NewManifestVerifier(c, nilSigs, time.Now); err == nil {
		t.Fatal("typed nil signatures")
	}
	if _, err := policyapp.NewManifestVerifier(c, s, nil); err == nil {
		t.Fatal("nil clock")
	}
}

func TestManifestVerifierConcurrentSnapshots(t *testing.T) {
	c, s, signed, a, at := fixture(t)
	v, _ := policyapp.NewManifestVerifier(c, s, func() time.Time { return at })
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			for range 5 {
				if got, err := v.Verify(context.Background(), signed, a); err != nil || got.Transition != policymodel.Genesis {
					t.Error(got, err)
				}
			}
		})
	}
	wg.Wait()
}
