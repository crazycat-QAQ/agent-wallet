package mpc

import (
	"context"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/signing"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	"time"
)

// The Policy use case supplies durable commit evidence on return. Production
// signing calls the quota final gate. A test hook may record the same evidence.
type GateCommit struct {
	Input                        signing.ApprovedSigningInput
	SessionID                    string
	ExposureReceipt, JournalHead identity.MessageDigest
	Version                      core.StateVersion
	CommittedAt                  time.Time
}

func (g GateCommit) Validate(d m.Descriptor, input signing.ApprovedSigningInput, now time.Time) error {
	if d.ValidateAt(identity.MessageTime(now.UnixMilli())) != nil || input.ValidateMPC() != nil {
		return core.ErrAuthorizationDenied
	}
	at := g.CommittedAt.UnixMilli()
	if g.Input != input || g.SessionID != d.Scope.SessionID || g.Version == 0 || uint64(g.Version) > core.MaxVersion || g.ExposureReceipt == (identity.MessageDigest{}) || g.JournalHead == (identity.MessageDigest{}) || g.CommittedAt.IsZero() || g.CommittedAt.After(now) || at < int64(d.CreatedAt) || at >= int64(d.ExpiresAt) {
		return core.ErrAuthorizationDenied
	}
	return nil
}

type BeforeSignatureCapable func(context.Context, m.Descriptor, signing.ApprovedSigningInput) (GateCommit, error)
type SignSource func(context.Context, m.Descriptor) (SignParameters, error)
type SignedResult func(context.Context, m.Descriptor, signing.SignatureResult) error
type ConfigSource func(context.Context, core.WalletRef, identity.MessageDigest, func(context.Context, ConfigScope, identity.MessageDigest, secret.SecretBytes) error) error

// Fetched from trusted authorization/plan records independently at each node.
// The public key is that of the approved source address.
type SignParameters struct {
	Input            signing.ApprovedSigningInput
	Prefix           wallet.DerivationPath
	PublicKey        [33]byte
	RootIdentityHash [32]byte // From the confirmed source address/Plan, stable across refresh.
}
