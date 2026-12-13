package auth

import (
	"context"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

// CurrentOwner rechecks an authenticator-issued principal inside the caller's
// transaction. It returns public credential metadata, never a claims constructor.
func (s *Authenticators) CurrentOwner(ctx context.Context, tx storageports.TxPorts, principal identitymodel.PrincipalContext) (identitymodel.OwnerCredential, error) {
	if ctx == nil || tx == nil {
		return identitymodel.OwnerCredential{}, domaincore.ErrInvalidArgument
	}
	p, ok := principal.(*principalContext)
	if s == nil || s.now == nil || !ok || p == nil || p.kind != identitymodel.PrincipalOwner {
		return identitymodel.OwnerCredential{}, domaincore.ErrAuthenticationFailed
	}
	v, err := validateCurrentPrincipal(ctx, tx, p, s.opts, s.now)
	if err != nil {
		return identitymodel.OwnerCredential{}, err
	}
	return v.owner, nil
}

func (s *Authenticators) FreshOwnerCommand(ctx context.Context, tx storageports.TxPorts, principal identitymodel.PrincipalContext) error {
	if _, err := s.CurrentOwner(ctx, tx, principal); err != nil {
		return err
	}
	p := principal.(*principalContext)
	head, err := tx.Replay().GetOwnerHead(ctx, p.registry)
	if err != nil {
		return err
	}
	if err = validateOwnerChainPrincipal(ctx, tx, head, p); err != nil {
		return err
	}
	if head.Sequence >= domaincore.MaxVersion || p.replay.Sequence != head.Sequence+1 || p.replay.PreviousCommandHash != head.CommandHash {
		return domaincore.ErrReplayDetected
	}
	return nil
}

// ValidateOwnerChain is a read-only history check for sealed instance inspection.
// It cannot mint an authenticated principal or consume a command.
func ValidateOwnerChain(ctx context.Context, tx storageports.TxPorts, head identitymodel.CommandChainHead, owner identitymodel.OwnerCredential) error {
	if ctx == nil || tx == nil {
		return domaincore.ErrInvalidArgument
	}
	if owner.Validate() != nil || owner.Status != identitymodel.CredentialActive {
		return domaincore.ErrAuthenticationFailed
	}
	p := &principalContext{registry: owner.Ref.InstanceID, id: string(owner.Ref.InstanceID), credential: owner.Ref.CredentialVersion, header: identitymodel.MessageHeader{KeyID: owner.Key.KeyID}}
	return validateOwnerChainPrincipal(ctx, tx, head, p)
}
