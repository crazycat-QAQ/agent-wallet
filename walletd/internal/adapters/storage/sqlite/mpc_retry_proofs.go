//go:build linux || darwin

package sqlite

import (
	"context"
	"database/sql"

	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	crypt "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	store "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

type retryProofBytes struct{ owner, local, policy []byte }

func readKeygenGrant(ctx context.Context, tx *sql.Tx, previous string, active bool) (store.KeygenRetryGrant, error) {
	var zero, g store.KeygenRetryGrant
	var proofs retryProofBytes
	e := tx.QueryRowContext(ctx, `SELECT previous_id,next_id,intent_hash,pairing_id,owner_proof,local_receipt,policy_receipt,valid_from,valid_until FROM mpc_keygen_retry_grants WHERE previous_id=?`, previous).Scan(&g.PreviousID, &g.NextID, &g.IntentHash, &g.PairingID, &proofs.owner, &proofs.local, &proofs.policy, &g.ValidFrom, &g.ValidUntil)
	if e != nil {
		return zero, rowError(e)
	}
	wire, e := canonical.New()
	if e != nil {
		return zero, e
	}
	if g.OwnerProof, e = wire.DecodeSignedOwnerCommand(proofs.owner); e != nil {
		return zero, core.ErrStorageFailure
	}
	if g.LocalReceipt, e = wire.DecodeSignedPeerEnvelope(proofs.local); e != nil {
		return zero, core.ErrStorageFailure
	}
	if g.PolicyReceipt, e = wire.DecodeSignedPeerEnvelope(proofs.policy); e != nil {
		return zero, core.ErrStorageFailure
	}
	old, e := readMPCRow(ctx, tx, previous)
	if e != nil {
		return zero, e
	}
	if _, e = verifyKeygenGrant(ctx, tx, old.Record, g, active); e != nil {
		return zero, e
	}
	return g, nil
}

func verifyKeygenGrant(ctx context.Context, tx *sql.Tx, old m.Record, g store.KeygenRetryGrant, active bool) (retryProofBytes, error) {
	var raw retryProofBytes
	if !validRetryGrant(g) || !matchesRetryIntent(old, g.NextID, g.IntentHash, g.ValidFrom, g.ValidUntil) {
		return raw, core.ErrStorageFailure
	}
	scope := old.Descriptor.Scope
	msg := g.OwnerProof.Message
	host, e := instanceIdentity(ctx, tx)
	if e != nil {
		return raw, e
	}
	intent := peering.KeygenRetryIntent{PreviousID: g.PreviousID, NextID: g.NextID, PreviousDescriptor: old.DescriptorHash, ValidFrom: g.ValidFrom, ValidUntil: g.ValidUntil, CreationID: scope.Operation.WalletCreationID}
	payload, e := intent.Encode()
	if e != nil {
		return raw, e
	}
	cmd := peering.Command{Action: peering.KeygenReauthorize, Environment: scope.Environment, Instance: host, PairingID: g.PairingID, OperationID: core.OperationID(msg.Request.RequestID), WalletID: scope.WalletID, Version: scope.WalletBindingVersion, Payload: payload}
	peerCodec, e := canonical.NewPeeringCodec()
	if e != nil {
		return raw, e
	}
	shared := msg.Header.BodyType == peering.TaskRetryBodyType
	if shared {
		cmd.Instance = old.Descriptor.Local.Device.Instance
	}
	bodyHash, e := peerCodec.HashPeerCommand(cmd)
	if e != nil {
		return raw, e
	}
	if shared {
		task, x := readTask(ctx, tx, host, core.OperationID(intent.CreationID))
		if x != nil || task.Task.Pair.PairingID != g.PairingID || task.Task.Wallet.WalletID != scope.WalletID || task.Task.Wallet.KeyRef != scope.KeyRef || task.Task.Wallet.Devices.Local != old.Descriptor.Local.Device || task.Task.Wallet.Devices.Policy != old.Descriptor.Policy.Device || peering.CheckTaskRetryEnvelope(cmd, g.OwnerProof, bodyHash, intent) != nil {
			return raw, core.ErrAuthenticationFailed
		}
	} else if msg.Header.Domain != identity.DomainOwnerCommand || msg.Header.BodyType != "mpc.keygen.reauthorize.v1" || msg.Header.BodyHash != bodyHash || msg.Header.Environment != scope.Environment || msg.Header.Resource != (identity.MessageResource{Kind: identity.ResourceInstance, InstanceID: host}) || g.ValidUntil > msg.Expiry || g.ValidUntil <= msg.IssuedAt || g.ValidUntil-msg.IssuedAt > m.MaxSessionLifetimeMillis {
		return raw, core.ErrAuthenticationFailed
	}
	wire, e := canonical.New()
	if e != nil {
		return raw, e
	}
	sig, e := crypt.New(wire)
	if e != nil {
		return raw, e
	}
	ref := identity.OwnerCredentialRef{InstanceID: host, CredentialVersion: identity.CredentialVersion(msg.Header.CredentialVersion)}
	owner, e := getOwner(ctx, tx, ref)
	if e != nil || owner.Key.KeyID != msg.Header.KeyID || sig.VerifyOwnerCommand(ctx, owner.Key.PublicKey, g.OwnerProof) != nil {
		return raw, core.ErrAuthenticationFailed
	}
	if active && owner.Status != identity.CredentialActive {
		return raw, core.ErrAuthorizationDenied
	}
	raw.owner, e = wire.EncodeSignedOwnerCommand(g.OwnerProof)
	if e != nil {
		return raw, e
	}
	if !shared {
		replay, e := readReplay(ctx, tx, identity.ReplayRef{Subject: identity.ReplaySubject{InstanceID: host, Kind: identity.PrincipalOwner, PrincipalID: string(host), CredentialVersion: ref.CredentialVersion}, MessageID: msg.MessageID})
		if e != nil || replay.ProofHash != identity.MessageDigest(authenticatedEnvelopeHash(identity.DomainOwnerCommand, raw.owner)) || replay.OperationID != cmd.OperationID || replay.Domain != msg.Header.Domain || replay.Proof.Sequence != msg.CommandSequence || replay.Proof.PreviousCommandHash != msg.PreviousCommandHash || replay.Idempotency.Key != msg.Request.IdempotencyKey {
			return raw, core.ErrAuthenticationFailed
		}
	}
	retired, e := signedRetirement(ctx, old, store.KeygenRetirement{Nomination: intent.Nomination(), Local: g.LocalReceipt, Policy: g.PolicyReceipt}, msg.IssuedAt)
	if e != nil {
		return raw, e
	}
	raw.local, raw.policy = retired.a, retired.b
	return raw, nil
}
