package auth

import (
	"bytes"
	"context"

	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	protocol "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

// VerifyCommittedOwnerOperation verifies historical public evidence, not a new
// authorization. Expired/revoked old credentials may prove a committed command;
// the caller must separately authenticate the current Owner before disclosing
// the result or releasing an uncertain lifecycle barrier.
func VerifyCommittedOwnerOperation(ctx context.Context, tx storage.TxPorts, ref core.OperationRef, authorization identity.SignedOwnerCommand, commandHash, proofHash identity.MessageDigest, result []byte, codec protocol.CanonicalCodec, signatures protocol.IdentitySignatures) error {
	if ctx == nil || tx == nil || ref.Validate() != nil || authorization.Validate() != nil || len(result) == 0 || len(result) > core.MaxOperationResultBytes || codec == nil || signatures == nil {
		return core.ErrInvalidArgument
	}
	m := authorization.Message
	expected := identity.MessageResource{Kind: identity.ResourceInstance, InstanceID: ref.Scope.InstanceID}
	if ref.Scope.WalletID != "" {
		expected.Kind = identity.ResourceWallet
		expected.WalletID = ref.Scope.WalletID
	}
	if m.Header.Resource != expected || m.Request.RequestID != string(ref.OperationID) {
		return core.ErrStorageFailure
	}
	parent, e := tx.Instances().Get(ctx, ref.Scope.InstanceID)
	if e != nil {
		return e
	}
	if parent.Validate() != nil || parent.Environment != m.Header.Environment {
		return core.ErrStorageFailure
	}
	owner, e := tx.Identity().GetOwner(ctx, identity.OwnerCredentialRef{InstanceID: ref.Scope.InstanceID, CredentialVersion: identity.CredentialVersion(m.Header.CredentialVersion)})
	if e != nil {
		return e
	}
	if owner.Validate() != nil || owner.Key.KeyID != m.Header.KeyID {
		return core.ErrStorageFailure
	}
	if e = signatures.VerifyOwnerCommand(ctx, owner.Key.PublicKey, authorization); e != nil {
		return e
	}
	h, e := codec.HashOwnerCommand(m)
	if e != nil || h != commandHash {
		return core.ErrStorageFailure
	}
	wire, e := codec.EncodeSignedOwnerCommand(authorization)
	if e != nil || authenticatedProofHash(identity.DomainOwnerCommand, wire) != proofHash {
		return core.ErrStorageFailure
	}
	op, e := tx.Operations().Get(ctx, ref)
	if e != nil {
		return e
	}
	if op.Kind != core.OperationAuthenticatedRequest || op.State != core.OperationSucceeded || !bytes.Equal(op.Result, result) {
		return core.ErrStorageFailure
	}
	subject := identity.ReplaySubject{InstanceID: ref.Scope.InstanceID, Kind: identity.PrincipalOwner, PrincipalID: string(ref.Scope.InstanceID), CredentialVersion: identity.CredentialVersion(m.Header.CredentialVersion)}
	replay, e := tx.Replay().Get(ctx, identity.ReplayRef{Subject: subject, MessageID: m.MessageID})
	if e != nil {
		return e
	}
	public := &principalContext{header: m.Header, resource: m.Header.Resource, request: m.Request}
	if replay.Subject != subject || replay.Proof != (identity.ReplayProof{MessageID: m.MessageID, Sequence: m.CommandSequence, PreviousCommandHash: m.PreviousCommandHash}) || replay.Domain != identity.DomainOwnerCommand || replay.SigningHash != commandHash || replay.ProofHash != proofHash || replay.OperationID != ref.OperationID || replay.Idempotency.Scope != ref.Scope || replay.Idempotency.Kind != core.OperationAuthenticatedRequest || replay.Idempotency.CallerID != replayCaller(subject, identity.DomainOwnerCommand) || replay.Idempotency.Key != m.Request.IdempotencyKey || replay.RequestID != m.Request.RequestID || replay.RequestHash != replayRequestHash(public) || replay.IssuedAt != m.IssuedAt || replay.Expiry != m.Expiry {
		return core.ErrStorageFailure
	}
	idem, e := tx.Idempotency().Get(ctx, replay.Idempotency)
	if e != nil {
		return e
	}
	if idem.OperationID != ref.OperationID || idem.BodyHash != [32]byte(replay.RequestHash) {
		return core.ErrStorageFailure
	}
	return ctx.Err()
}

// VerifyOwnerEvidence checks an immutable result against the original signed command.
func (s *Authenticators) VerifyOwnerEvidence(c context.Context, tx storage.TxPorts, ref core.OperationRef, original identity.SignedOwnerCommand, hash, proofHash identity.MessageDigest, result []byte) error {
	return VerifyCommittedOwnerOperation(c, tx, ref, original, hash, proofHash, result, s.codec, s.signatures)
}
