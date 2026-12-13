package pairing

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strconv"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/management"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

func (s *Service) InstallationLookup(ctx context.Context, original []byte, query identity.SignedOwnerCommand) (m.InstallationResult, error) {
	return s.d.Sessions.InstallationLookup(ctx, original, query)
}

func (s *Sessions) InstallationLookup(ctx context.Context, original []byte, query identity.SignedOwnerCommand) (out m.InstallationResult, err error) {
	old, e := s.d.Identity.DecodeSignedOwnerCommand(original)
	if e != nil {
		return out, e
	}
	if old.Message.Header.BodyType == "transaction.owner.read.v1" || old.Message.Header.BodyType == "transaction.nonce-repair.grant.v1" {
		// The original transaction routes wait for the store. Their recovery reads
		// must do the same when A's background poller holds the SQLite connection.
		ctx = storage.PeerAdmission(ctx)
	}
	action := identity.APIAction("agent.binding.installation.read")
	resource := identity.MessageResource{Kind: identity.ResourceInstance, InstanceID: s.d.Instance}
	if old.Message.Header.BodyType == "mpc.wallet.unlock.v1" {
		action = "mpc.wallet.unlock.read"
		resource = old.Message.Header.Resource
	}
	digest := sha256.Sum256(append([]byte(string(action)+".v1\x00"), original...))
	p, e := s.ownerFor(ctx, query, action, digest, resource)
	if e != nil {
		return out, e
	}
	q := query.Message
	b := old.Message
	if b.Header.Environment != s.d.Environment || b.Header.Resource.InstanceID != s.d.Instance || q.Request.RequestID == b.Request.RequestID || q.CommandSequence != 1 || q.PreviousCommandHash != (identity.MessageDigest{}) {
		return out, core.ErrScopeMismatch
	}
	switch b.Header.BodyType {
	case "mpc.recovery.complete.ready.v1":
		if s.d.Role != core.RoleLocal || b.Header.Resource.Kind != identity.ResourceWallet {
			return out, core.ErrScopeMismatch
		}
	case "mpc.recovery.complete.v1", "mpc.wallet.unlock.v1":
		if b.Header.Resource.Kind != identity.ResourceWallet {
			return out, core.ErrScopeMismatch
		}
	case "transaction.owner.read.v1", "transaction.nonce-repair.grant.v1":
		// Resolve an expired Owner sequence slot before another management command uses it.
		if s.d.Role != core.RoleLocal || b.Header.Resource.Kind != identity.ResourceWallet {
			return out, core.ErrScopeMismatch
		}
	case "policy.reserve.release.v1", "wallet.activate.v1", "policy.write.v1", "instance.peer.policy.reserve.v1", "agent.binding.draft.v1", "agent.binding.read.v1":
		if s.d.Role != core.RoleLocal {
			return out, core.ErrAuthorizationDenied
		}
	case "instance.pair.prepare.v1", "instance.pair.v1", "instance.pair.read.v1", "instance.peer.certificate.v1", "instance.peer.connect.v1":
		if b.Header.Resource.Kind != identity.ResourceInstance || (b.Header.BodyType == "instance.peer.connect.v1" && s.d.Role != core.RoleLocal) {
			return out, core.ErrScopeMismatch
		}
	case "instance.peer.wallet.binding.renew.prepare.v1", "instance.peer.wallet.binding.renew.commit.v1":
		if b.Header.Resource.Kind != identity.ResourceInstance {
			return out, core.ErrScopeMismatch
		}
	case "instance.peer.policy.install.v1", "policy.install.abort.v1":
		if s.d.Role != core.RolePolicy {
			return out, core.ErrAuthorizationDenied
		}
	default:
		return out, core.ErrAuthorizationDenied
	}
	h, e := s.d.Identity.HashOwnerCommand(b)
	if e != nil {
		return out, e
	}
	ref := core.OperationRef{Scope: core.OperationScope{InstanceID: s.d.Instance, WalletID: b.Header.Resource.WalletID}, OperationID: core.OperationID(b.Request.RequestID)}
	err = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		if _, e := s.d.Authenticate.CurrentOwner(c, tx, p); e != nil {
			return e
		}
		cred, e := tx.Identity().GetOwner(c, identity.OwnerCredentialRef{InstanceID: s.d.Instance, CredentialVersion: identity.CredentialVersion(b.Header.CredentialVersion)})
		if e != nil {
			return e
		}
		if b.Header.KeyID != cred.Key.KeyID {
			return core.ErrAuthenticationFailed
		}
		if e = s.d.Signatures.VerifyOwnerCommand(c, cred.Key.PublicKey, old); e != nil {
			return e
		}
		out = m.InstallationResult{Query: q.Request.RequestID, Operation: b.Request.RequestID, Hash: hex.EncodeToString(h[:]), State: "UNOBSERVED"}
		head, e := tx.Replay().GetOwnerHead(c, s.d.Instance)
		if e != nil {
			return e
		}
		out.HeadSequence = strconv.FormatUint(uint64(head.Sequence), 10)
		out.HeadHash = hex.EncodeToString(head.CommandHash[:])
		out.OriginalExpired = s.d.Now().UnixMilli() >= int64(b.Expiry)
		op, e := tx.Operations().Get(c, ref)
		if errors.Is(e, core.ErrNotFound) {
			return nil
		}
		if e != nil {
			return e
		}
		if e = s.d.Authenticate.VerifyOwnerEvidence(c, tx, ref, old, h, identity.ProofDigest(identity.DomainOwnerCommand, original), op.Result); e != nil {
			return e
		}
		out.State = "COMMITTED"
		out.Result = op.Result
		return nil
	})
	return
}
