package auth

import (
	"bytes"
	"context"
	"encoding/json"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	protocolports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

func VerifyCommittedRotation(ctx context.Context, tx storageports.TxPorts, r identitymodel.CredentialRotationRecord, ownerKey identitymodel.IdentityPublicKey, codec protocolports.CanonicalCodec, bodies protocolports.CredentialRotationCodec, signatures protocolports.IdentitySignatures, deviceSignatures protocolports.DeviceRotationSignatures) error {
	if e := VerifyCredentialRotationRecord(ctx, r, ownerKey, codec, bodies, signatures, deviceSignatures); e != nil {
		return e
	}
	parent, e := tx.Instances().Get(ctx, r.Ref.Scope.InstanceID)
	if e != nil {
		return e
	}
	// A valid signature in another environment is not evidence for this
	// instance's history. Live authentication already checks this binding;
	// recovery and restart verification must enforce it independently too.
	if parent.Validate() != nil || parent.ID != r.Subject.InstanceID || parent.Environment != r.Authorization.Message.Header.Environment {
		return domaincore.ErrStorageFailure
	}
	op, e := tx.Operations().Get(ctx, domaincore.OperationRef{Scope: r.Ref.Scope, OperationID: r.Ref.OperationID})
	if e != nil {
		return e
	}
	want, e := json.Marshal(r.Result())
	if e != nil || op.Kind != domaincore.OperationAuthenticatedRequest || op.State != domaincore.OperationSucceeded || !bytes.Equal(op.Result, want) {
		return domaincore.ErrStorageFailure
	}
	m := r.Authorization.Message
	subject := identitymodel.ReplaySubject{InstanceID: r.Ref.Scope.InstanceID, Kind: identitymodel.PrincipalOwner, PrincipalID: string(r.Ref.Scope.InstanceID), CredentialVersion: identitymodel.CredentialVersion(m.Header.CredentialVersion)}
	replay, e := tx.Replay().Get(ctx, identitymodel.ReplayRef{Subject: subject, MessageID: m.MessageID})
	if e != nil {
		return e
	}
	public := &principalContext{header: m.Header, resource: m.Header.Resource, request: m.Request}
	if replay.Subject != subject || replay.Proof != (identitymodel.ReplayProof{MessageID: m.MessageID, Sequence: m.CommandSequence, PreviousCommandHash: m.PreviousCommandHash}) || replay.SigningHash != r.CommandHash || replay.ProofHash != r.ProofHash || replay.OperationID != r.Ref.OperationID || replay.Idempotency.Scope != r.Ref.Scope || replay.Idempotency.CallerID != replayCaller(subject, identitymodel.DomainOwnerCommand) || replay.Idempotency.Key != m.Request.IdempotencyKey || replay.RequestID != m.Request.RequestID || replay.RequestHash != replayRequestHash(public) || replay.IssuedAt != m.IssuedAt || replay.Expiry != m.Expiry {
		return domaincore.ErrStorageFailure
	}
	idem, e := tx.Idempotency().Get(ctx, replay.Idempotency)
	if e != nil {
		return e
	}
	if idem.OperationID != r.Ref.OperationID || idem.BodyHash != [32]byte(replay.RequestHash) {
		return domaincore.ErrStorageFailure
	}
	return nil
}

func validateOwnerChainPrincipal(ctx context.Context, tx storageports.TxPorts, h identitymodel.CommandChainHead, p *principalContext) error {
	if h.Validate() != nil || h.InstanceID != p.registry {
		return domaincore.ErrAuthenticationFailed
	}
	if h.CredentialVersion == p.credential {
		return nil
	}
	if uint64(h.CredentialVersion) >= domaincore.MaxVersion || p.credential != h.CredentialVersion+1 {
		return domaincore.ErrAuthenticationFailed
	}
	r, e := tx.Rotations().GetByCredential(ctx, identitymodel.ReplaySubject{InstanceID: p.registry, Kind: identitymodel.PrincipalOwner, PrincipalID: p.id, CredentialVersion: p.credential})
	if e != nil {
		return e
	}
	if r.Validate() != nil || r.Subject.Kind != identitymodel.PrincipalOwner || r.PreviousVersion() != h.CredentialVersion || r.CommandHash != h.CommandHash || r.Authorization.Message.CommandSequence != h.Sequence || r.KeyID != p.header.KeyID {
		return domaincore.ErrAuthenticationFailed
	}
	return nil
}

// All recorded signatures are verified over their original canonical message;
// historical authorization expiry is not a reason to erase a committed change.
func VerifyCredentialRotationRecord(ctx context.Context, r identitymodel.CredentialRotationRecord, ownerKey identitymodel.IdentityPublicKey, codec protocolports.CanonicalCodec, bodies protocolports.CredentialRotationCodec, signatures protocolports.IdentitySignatures, deviceSignatures protocolports.DeviceRotationSignatures) error {
	if r.Validate() != nil {
		return domaincore.ErrStorageFailure
	}
	var hash identitymodel.MessageDigest
	var e error
	switch r.Subject.Kind {
	case identitymodel.PrincipalOwner:
		hash, e = bodies.HashOwnerRotationBody(r.OwnerBody)
	case identitymodel.PrincipalAgent:
		hash, e = bodies.HashAgentRotationBody(r.AgentBody)
	case identitymodel.PrincipalDevice:
		hash, e = bodies.HashDeviceRotationBody(r.DeviceBody)
	}
	if e != nil || hash != r.Authorization.Message.Header.BodyHash {
		return domaincore.ErrStorageFailure
	}
	if e = signatures.VerifyOwnerCommand(ctx, ownerKey, r.Authorization); e != nil {
		return e
	}
	command, e := codec.HashOwnerCommand(r.Authorization.Message)
	if e != nil || command != r.CommandHash {
		return domaincore.ErrStorageFailure
	}
	wire, e := codec.EncodeSignedOwnerCommand(r.Authorization)
	if e != nil || authenticatedProofHash(identitymodel.DomainOwnerCommand, wire) != r.ProofHash {
		return domaincore.ErrStorageFailure
	}
	switch r.Subject.Kind {
	case identitymodel.PrincipalOwner:
		if e = VerifyNewOwnerPossession(ctx, r.OwnerBody, r.Authorization, r.NewOwnerProof, signatures); e != nil {
			return e
		}
	case identitymodel.PrincipalAgent:
		if e = VerifyNewAgentPossession(ctx, r.AgentBody, r.Authorization, r.NewAgentProof, signatures); e != nil {
			return e
		}
	case identitymodel.PrincipalDevice:
		if deviceSignatures == nil {
			return domaincore.ErrIdentityUnavailable
		}
		if e = deviceSignatures.VerifyDeviceRotation(ctx, r.DeviceStatement.PreviousPublicKey, r.DeviceStatement, r.PreviousDeviceSignature); e != nil {
			return e
		}
		if e = deviceSignatures.VerifyDeviceRotation(ctx, r.PublicKey, r.DeviceStatement, r.DeviceSignature); e != nil {
			return e
		}
	}
	return nil
}

func VerifyNewOwnerPossession(ctx context.Context, b identitymodel.OwnerRotationBody, old identitymodel.SignedOwnerCommand, proof identitymodel.SignedOwnerCommand, sig protocolports.IdentitySignatures) error {
	m := old.Message
	m.Header.KeyID = identitymodel.IdentityKeyID(b.PublicKey)
	m.Header.CredentialVersion = domaincore.StateVersion(b.ExpectedCredentialVersion + 1)
	if proof.Message != m {
		return domaincore.ErrIdentityKeyMismatch
	}
	return sig.VerifyOwnerCommand(ctx, b.PublicKey, proof)
}

func VerifyNewAgentPossession(ctx context.Context, b identitymodel.AgentRotationBody, owner identitymodel.SignedOwnerCommand, proof identitymodel.SignedAgentRequest, sig protocolports.IdentitySignatures) error {
	o := owner.Message
	m := proof.Message
	expected := o.Header
	expected.Domain = identitymodel.DomainAgentRequest
	expected.KeyID = identitymodel.IdentityKeyID(b.PublicKey)
	expected.CredentialVersion = domaincore.StateVersion(b.ExpectedCredentialVersion + 1)
	if m.Header != expected || m.AgentID != b.AgentID || m.Request != o.Request || m.Replay != (identitymodel.SessionReplay{MessageID: o.MessageID, SessionID: identitymodel.RotationPossessionSession, Sequence: 1, IssuedAt: o.IssuedAt, Expiry: o.Expiry}) {
		return domaincore.ErrIdentityKeyMismatch
	}
	return sig.VerifyAgentRequest(ctx, b.PublicKey, proof)
}
