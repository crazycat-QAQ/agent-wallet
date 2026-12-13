package secret

import (
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"slices"
	"time"
)

const MinUnlockTTL = time.Second

const MaxUnlockTTL = 24 * time.Hour

type LeaseLimits struct{ DefaultTTL, MaxTTL time.Duration }

func DefaultLeaseLimits() LeaseLimits {
	return LeaseLimits{DefaultTTL: time.Hour, MaxTTL: 10 * time.Hour}
}

func (l LeaseLimits) Validate() error {
	if l.DefaultTTL < MinUnlockTTL || l.MaxTTL < l.DefaultTTL || l.MaxTTL > MaxUnlockTTL || l.DefaultTTL%time.Second != 0 || l.MaxTTL%time.Second != 0 {
		return domaincore.ErrInvalidArgument
	}
	return nil
}

// UnlockPolicy is supplied by trusted application authorization, not accepted
// as proof of permission from a remote caller. Duration zero uses server default.
type UnlockPolicy struct {
	UntilSealed bool // Only protected A/B process startup may request this lifetime.
	Duration    time.Duration
	Purposes    []SecretPurpose
}

func (p UnlockPolicy) Resolve(kind SecretScopeKind, limits LeaseLimits) (UnlockPolicy, error) {
	if err := limits.Validate(); err != nil {
		return UnlockPolicy{}, err
	}
	if kind != ScopeInstance && kind != ScopeWallet {
		return UnlockPolicy{}, domaincore.ErrInvalidArgument
	}
	if p.UntilSealed && (kind != ScopeInstance || p.Duration != 0) {
		return UnlockPolicy{}, domaincore.ErrInvalidArgument
	}
	if p.Duration == 0 {
		p.Duration = limits.DefaultTTL
	}
	if p.Duration < MinUnlockTTL || p.Duration > limits.MaxTTL || p.Duration%time.Second != 0 || len(p.Purposes) == 0 || len(p.Purposes) > 5 {
		return UnlockPolicy{}, domaincore.ErrInvalidArgument
	}
	for i, purpose := range p.Purposes {
		if purpose.ScopeKind() != kind || slices.Contains(p.Purposes[:i], purpose) {
			return UnlockPolicy{}, domaincore.ErrInvalidArgument
		}
	}
	if p.UntilSealed {
		p.Duration = 0
	}
	p.Purposes = slices.Clone(p.Purposes)
	return p, nil
}

// Password is borrowed for this call only. The caller owns it and must Destroy
// it immediately after Unlock/Unseal; neither password nor KEK is cached.
type UnlockRequest struct {
	Password SecretBytes
	Policy   UnlockPolicy
}

// LockStatus contains no bearer token or secret. Status is a snapshot, not an
// authorization grant. Wallet expiry can be shortened to the instance expiry.
type LockStatus struct {
	Unlocked            bool
	IssuedAt, ExpiresAt time.Time
	DataKeyVersion      DataKeyVersion
	CredentialVersion   domaincore.StateVersion
}
