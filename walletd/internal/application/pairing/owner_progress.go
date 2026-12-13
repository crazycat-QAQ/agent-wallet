package pairing

import (
	"context"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"strconv"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/auth"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/management"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

func (n *TaskParticipant) CommandProgress(ctx context.Context, q m.Request) (map[string]any, error) {
	d := n.s.d
	b := q.Body
	if b.Action != "owner.command-progress" {
		return nil, core.ErrScopeMismatch
	}
	hash, err := d.ManagementCodec.HashManagement(b)
	if err != nil {
		return nil, err
	}
	pr, err := n.managementOwner(ctx, b, q.Proof, string(b.Operation), hash, b.Action, true)
	if err != nil {
		return nil, err
	}
	out := map[string]any{"instance_id": b.Instance, "role": d.Role, "environment": b.Environment, "query_id": b.Operation}
	err = d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		owner, e := d.Authenticate.CurrentOwner(c, tx, pr)
		if e != nil {
			return e
		}
		head, e := tx.Replay().GetOwnerHead(c, b.Instance)
		if e != nil {
			return e
		}
		if e = auth.ValidateOwnerChain(c, tx, head, owner); e != nil {
			return e
		}
		out["record_version"] = strconv.FormatUint(uint64(owner.Version), 10)
		out["owner_version"] = strconv.FormatUint(uint64(owner.Ref.CredentialVersion), 10)
		out["head_sequence"] = strconv.FormatUint(uint64(head.Sequence), 10)
		out["head_hash"] = hexDigest(head.CommandHash)
		out["observed_at_ms"] = d.Now().UnixMilli()
		return nil
	})
	return out, err
}

func (n *TaskParticipant) RotateOwner(ctx context.Context, q identity.OwnerRotationRequest) (identity.CredentialRotationResult, error) {
	if n.s.d.Rotations == nil {
		return identity.CredentialRotationResult{}, core.ErrIdentityUnavailable
	}
	return n.s.d.Rotations.RotateOwner(ctx, q)
}
func (n *TaskParticipant) ResolveOwnerRotation(ctx context.Context, q identity.RotationResolutionRequest) (identity.CredentialRotationResult, error) {
	if n.s.d.Rotations == nil {
		return identity.CredentialRotationResult{}, core.ErrIdentityUnavailable
	}
	return n.s.d.Rotations.Resolve(ctx, q)
}
