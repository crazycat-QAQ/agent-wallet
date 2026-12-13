package mpcsession

import (
	"context"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	peer "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

// Explicitly separate from initial authorization. Evidence of non-start alone
// does not grant permission to reuse an Owner command.
type RetryAuthorizer interface {
	AuthorizeUnstartedRetry(context.Context, storage.TxPorts, m.Descriptor, m.Descriptor) error
}

func (g *Gate) checkSuccessor(ctx context.Context, tx storage.TxPorts, pid string, old m.Record, next m.Descriptor) error {
	auth, ok := g.auth.(RetryAuthorizer)
	if !ok {
		return core.ErrAuthorizationDenied
	}
	if e := m.ValidateSuccessor(old.Descriptor, next); e != nil {
		return e
	}
	if e := next.ValidateAt(identity.MessageTime(g.now().UnixMilli())); e != nil {
		return e
	}
	if e := g.trust.CheckMPCBinding(ctx, tx, pid, next); e != nil {
		return e
	}
	// Legacy operation sources grant each successor explicitly. A task source
	// checks its grant and proposed successor here; normal admission requires
	// the successor to already own the task slot after bilateral Transfer.
	if scoped, ok := auth.(interface {
		AuthorizeProposedSuccessor(context.Context, storage.TxPorts, m.Descriptor, m.Descriptor) error
	}); ok {
		if e := scoped.AuthorizeProposedSuccessor(ctx, tx, old.Descriptor, next); e != nil {
			return e
		}
	} else if e := g.auth.AuthorizeMPC(ctx, tx, next); e != nil {
		return e
	}
	if e := auth.AuthorizeUnstartedRetry(ctx, tx, old.Descriptor, next); e != nil {
		return e
	}
	return next.ValidateAt(identity.MessageTime(g.now().UnixMilli()))
}
func (g *Gate) Fence(ctx context.Context, pid, id string, next m.Descriptor, nextHash identity.MessageDigest, stmt *peer.CertificateStatement, remote *identity.SignedPeerEnvelope) (out identity.SignedPeerEnvelope, err error) {
	if g == nil || ctx == nil || nextHash == (identity.MessageDigest{}) {
		return out, core.ErrInvalidArgument
	}
	if (g.role == core.RolePolicy) != (stmt != nil) || (stmt == nil) != (remote == nil) {
		return out, core.ErrAuthorizationDenied
	}
	if e := g.trust.CheckMPCLive(ctx, next); e != nil {
		return out, e
	}
	control := m.Control{Kind: m.StopOpening, Hash: nextHash, Generation: 1, Issued: next.CreatedAt, Expiry: next.ExpiresAt}
	var fenced m.Record
	err = g.localTx(ctx, func(tx storage.TxPorts) error {
		call := tx.Context()
		old, e := tx.MPCSessions().Get(call, id)
		if e != nil {
			return e
		}
		if e = g.checkSuccessor(call, tx, pid, old.Record, next); e != nil {
			return e
		}
		// Verify before this transaction can commit a fence. A bad peer proof rolls
		// back the fence and any provisional change to UNKNOWN.
		fenced, e = tx.MPCSessions().Fence(call, id, next, identity.MessageTime(g.now().UnixMilli()))
		if e != nil {
			return e
		}
		if e = tx.MPCSessions().CheckFence(call, id, control); e != nil {
			return e
		}
		if g.role == core.RolePolicy {
			return g.verifyControl(call, pid, *stmt, fenced, control, core.RoleLocal, *remote)
		}
		return nil
	})
	if err != nil {
		return out, err
	}
	return g.trust.SignMPCOpeningStop(ctx, pid, fenced, control)
}
func (g *Gate) Transfer(ctx context.Context, pid, id string, next m.Descriptor, a, b identity.SignedPeerEnvelope) error {
	if e := g.trust.CheckMPCLive(ctx, next); e != nil {
		return e
	}
	return g.localTx(ctx, func(tx storage.TxPorts) error {
		old, e := tx.MPCSessions().Get(tx.Context(), id)
		if e != nil {
			return e
		}
		if e = g.checkSuccessor(tx.Context(), tx, pid, old.Record, next); e != nil {
			return e
		}
		_, e = tx.MPCSessions().Transfer(tx.Context(), id, next, a, b)
		return e
	})
}
func (g *Gate) verifyControl(ctx context.Context, pid string, stmt peer.CertificateStatement, r m.Record, control m.Control, role core.NodeRole, proof identity.SignedPeerEnvelope) error {
	part := r.Descriptor.Local
	if role == core.RolePolicy {
		part = r.Descriptor.Policy
	}
	if e := g.checkStatement(pid, stmt, r.Descriptor, part.Device.Instance); e != nil {
		return e
	}
	msg, e := control.Message(r, role)
	if e != nil || msg != proof.Message {
		return core.ErrAuthenticationFailed
	}
	return g.sig.VerifyPeerEnvelope(ctx, part.Device.Key.PublicKey, proof)
}
