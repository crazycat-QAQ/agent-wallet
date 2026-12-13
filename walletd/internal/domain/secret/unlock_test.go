package secret_test

import (
	"errors"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"testing"
	"time"
)

func TestUnlockPolicyLimitsAndScope(t *testing.T) {
	limits := secretmodel.DefaultLeaseLimits()
	if limits.DefaultTTL != time.Hour || limits.MaxTTL != 10*time.Hour {
		t.Fatal("wrong defaults")
	}
	p := secretmodel.UnlockPolicy{Purposes: []secretmodel.SecretPurpose{secretmodel.PurposeSeed}}
	got, err := p.Resolve(secretmodel.ScopeWallet, limits)
	if err != nil || got.Duration != time.Hour {
		t.Fatal("default resolution")
	}
	got.Purposes[0] = secretmodel.PurposeMnemonic
	if p.Purposes[0] != secretmodel.PurposeSeed {
		t.Fatal("policy alias")
	}
	for _, duration := range []time.Duration{-1, time.Millisecond, 1500 * time.Millisecond, 11 * time.Hour, 25 * time.Hour} {
		p.Duration = duration
		if _, err := p.Resolve(secretmodel.ScopeWallet, limits); !errors.Is(err, domaincore.ErrInvalidArgument) {
			t.Fatal("duration accepted")
		}
	}
	for _, p := range []secretmodel.UnlockPolicy{{}, {Purposes: []secretmodel.SecretPurpose{secretmodel.PurposeDeviceAudit}}, {Purposes: []secretmodel.SecretPurpose{secretmodel.PurposeSeed, secretmodel.PurposeSeed}}} {
		if _, err := p.Resolve(secretmodel.ScopeWallet, limits); err == nil {
			t.Fatal("invalid permission accepted")
		}
	}
	for _, limits := range []secretmodel.LeaseLimits{{}, {DefaultTTL: 2 * time.Hour, MaxTTL: time.Hour}, {DefaultTTL: time.Hour, MaxTTL: 25 * time.Hour}, {DefaultTTL: 1500 * time.Millisecond, MaxTTL: time.Hour}} {
		if limits.Validate() == nil {
			t.Fatal("invalid limits")
		}
	}
}
