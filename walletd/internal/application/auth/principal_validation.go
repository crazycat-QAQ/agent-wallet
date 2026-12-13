package auth

import (
	"context"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"slices"
	"time"
)

// Shared transactional identity gate for authorization and replay. This reads
// PUBLIC identity/metadata only; it neither authenticates new wire messages nor
// consumes replay, checks API actions, authorizes Peer binding, or unlocks keys.
func validateCurrentPrincipal(ctx context.Context, tx storageports.TxPorts, p *principalContext, opts AuthenticationOptions, now func() time.Time) (authenticationSnapshot, error) {
	var empty authenticationSnapshot
	if err := ctx.Err(); err != nil {
		return empty, err
	}
	if p == nil || p.registry != opts.InstanceID || p.resource.InstanceID != opts.InstanceID || p.resource != p.header.Resource || p.credential != identitymodel.CredentialVersion(p.header.CredentialVersion) {
		return empty, domaincore.ErrAuthenticationFailed
	}
	auth := Authenticators{opts: opts, now: now}
	if e := auth.window(p.issued, p.expiry); e != nil {
		return empty, e
	}
	q := authenticationRequest{kind: p.kind, header: p.header, agentID: p.id, deviceID: p.id, sender: p.subject, role: p.role}
	current, err := auth.load(ctx, tx, q)
	if err != nil {
		return empty, authenticationError(err)
	}
	if current.key(p.kind).KeyID != p.header.KeyID {
		return empty, domaincore.ErrAuthenticationFailed
	}
	switch p.kind {
	case identitymodel.PrincipalAgent:
		if current.agent.Version != p.record || current.agent.BindingVersion != p.binding || !slices.Equal(current.agent.Scopes, p.scopes) || p.subject != opts.InstanceID {
			return empty, domaincore.ErrAuthenticationFailed
		}
		if current.wallet.Mode == domaincore.WalletLocalHD && opts.LocalPolicySignatures != nil {
			f, err := VerifiedLocalAgentPolicy(ctx, tx, opts.LocalPolicySignatures, current.parent.Environment, current.wallet.Ref, current.agent)
			if err != nil {
				return empty, err
			}
			at := identitymodel.MessageTime(now().UnixMilli())
			if f.Agent.Status != identitymodel.CredentialActive || at < f.NotBefore || at >= f.ExpiresAt {
				return empty, domaincore.ErrAuthorizationDenied
			}
			current.localPolicy = &f
		}
	case identitymodel.PrincipalOwner:
		if current.owner.Version != p.record || p.id != string(opts.InstanceID) || p.subject != opts.InstanceID {
			return empty, domaincore.ErrAuthenticationFailed
		}
	case identitymodel.PrincipalDevice:
		if current.device.Version != p.record || current.device.SubjectInstanceID != p.subject || current.device.NodeRole != p.role {
			return empty, domaincore.ErrAuthenticationFailed
		}
	default:
		return empty, domaincore.ErrAuthenticationFailed
	}
	if err = ctx.Err(); err != nil {
		return empty, err
	}
	return current, nil
}
