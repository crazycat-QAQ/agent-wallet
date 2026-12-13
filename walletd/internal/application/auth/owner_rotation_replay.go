package auth

import (
	"context"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	storagemodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/storage"
	authports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/auth"
	protocolports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

// Only a verified, exact Owner rotation can replace ReplayGuard's ordinary
// final principal check. No generic post-check callback is exported.
type OwnerRotationReplay struct {
	replay     *ReplayGuard
	codec      protocolports.CanonicalCodec
	bodies     protocolports.CredentialRotationCodec
	signatures protocolports.IdentitySignatures
}

func NewOwnerRotationReplay(replay *ReplayGuard, codec protocolports.CanonicalCodec, bodies protocolports.CredentialRotationCodec, signatures protocolports.IdentitySignatures) (*OwnerRotationReplay, error) {
	if replay == nil || codec == nil || bodies == nil || signatures == nil {
		return nil, domaincore.ErrInvalidArgument
	}
	return &OwnerRotationReplay{replay: replay, codec: codec, bodies: bodies, signatures: signatures}, nil
}

func (s *OwnerRotationReplay) Execute(ctx context.Context, principal identitymodel.PrincipalContext, input identitymodel.ReplayExecution, parent storagemodel.InstanceMetadata, owner identitymodel.OwnerCredential, r identitymodel.CredentialRotationRecord, effect authports.ReplayEffect) (identitymodel.ReplayResult, error) {
	p, ok := principal.(*principalContext)
	if s == nil || s.replay == nil || !ok || p == nil || p.kind != identitymodel.PrincipalOwner || p.header.Domain != identitymodel.DomainOwnerCommand || p.header.BodyType != "owner.rotate.v1" || effect == nil || r.Validate() != nil || r.Subject.Kind != identitymodel.PrincipalOwner || r.Authorization.Message.Header.BodyHash != p.header.BodyHash || r.CommandHash != p.signing || r.ProofHash != p.proof || r.Ref.OperationID != input.OperationID || owner.Ref.InstanceID != p.registry || parent.ID != p.registry || r.Subject.InstanceID != p.registry || r.PreviousVersion() != p.credential || r.PreviousRecordVersion() != owner.Version {
		return identitymodel.ReplayResult{}, domaincore.ErrAuthenticationFailed
	}
	return s.replay.execute(ctx, p, input, func(c context.Context, tx storageports.TxPorts, ref domaincore.OperationRef) ([]byte, error) {
		current, e := validateCurrentPrincipal(c, tx, p, s.replay.opts, s.replay.now)
		if e != nil {
			return nil, e
		}
		if current.parent != parent || current.owner != owner {
			return nil, domaincore.ErrVersionConflict
		}
		// Rehash the body and verify both old/new signatures here. This typed
		// seam cannot turn an unrelated valid principal into an Owner change.
		if e = VerifyCredentialRotationRecord(c, r, owner.Key.PublicKey, s.codec, s.bodies, s.signatures, nil); e != nil {
			return nil, e
		}
		return effect(c, tx, ref)
	}, func(c context.Context, tx storageports.TxPorts, p *principalContext) error {
		return s.validateTransition(c, tx, p, parent, owner, r)
	})
}

func (s *OwnerRotationReplay) validateTransition(ctx context.Context, tx storageports.TxPorts, p *principalContext, beforeParent storagemodel.InstanceMetadata, beforeOwner identitymodel.OwnerCredential, r identitymodel.CredentialRotationRecord) error {
	old, e := tx.Identity().GetOwner(ctx, beforeOwner.Ref)
	if e != nil {
		return e
	}
	wantOld := beforeOwner
	wantOld.Status = identitymodel.CredentialRevoked
	wantOld.Version++
	wantOld.UpdatedAt = r.CreatedAt
	if old != wantOld {
		return domaincore.ErrVersionConflict
	}
	next, e := tx.Identity().GetActiveOwner(ctx, beforeParent.ID)
	if e != nil {
		return e
	}
	wantNew := identitymodel.OwnerCredential{Ref: identitymodel.OwnerCredentialRef{InstanceID: beforeParent.ID, CredentialVersion: r.Subject.CredentialVersion}, Key: identitymodel.CredentialKey{PublicKey: r.PublicKey, KeyID: r.KeyID}, Status: identitymodel.CredentialActive, RecordVersion: domaincore.RecordVersion{Version: 2, CreatedAt: r.CreatedAt, UpdatedAt: r.CreatedAt}}
	parent, e := tx.Instances().Get(ctx, beforeParent.ID)
	if e != nil {
		return e
	}
	wantParent := beforeParent
	wantParent.Version++
	wantParent.OwnerPublicKeyVersion = uint64(r.Subject.CredentialVersion)
	wantParent.UpdatedAt = r.CreatedAt
	if next != wantNew || parent != wantParent {
		return domaincore.ErrVersionConflict
	}
	saved, e := tx.Rotations().Get(ctx, r.Ref)
	if e != nil {
		return e
	}
	if saved.CommandHash != p.signing || saved.ProofHash != p.proof || saved.PublicKey != next.Key.PublicKey || saved.PreviousVersion() != p.credential {
		return domaincore.ErrStorageFailure
	}
	head, e := tx.Replay().GetOwnerHead(ctx, p.registry)
	if e != nil {
		return e
	}
	if head.CredentialVersion != p.credential || head.Sequence != p.replay.Sequence || head.CommandHash != p.signing {
		return domaincore.ErrReplayDetected
	}
	auth := Authenticators{now: s.replay.now}
	if e = auth.window(p.issued, p.expiry); e != nil {
		return e
	}
	return ctx.Err()
}
