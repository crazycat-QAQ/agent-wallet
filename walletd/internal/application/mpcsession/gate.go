package mpcsession

import (
	"context"
	"time"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	peer "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

type Trust interface {
	SignMPCOpeningStop(context.Context, string, m.Record, m.Control) (identity.SignedPeerEnvelope, error)
	CheckMPCLive(context.Context, m.Descriptor) error
	SignMPCRound(context.Context, string, m.Header, []byte) (m.Envelope, error)
	CheckMPCBinding(context.Context, storage.TxPorts, string, m.Descriptor) error
	SignMPCHandshake(context.Context, string, m.Record, bool) (identity.SignedPeerEnvelope, error)
}

// The trusted operation implementation must resolve current operation proofs
// from its own state. Binding, TLS and hashes supplied by the peer never suffice.
type OperationAuthorizer interface {
	AuthorizeMPC(context.Context, storage.TxPorts, m.Descriptor) error
}
type Gate struct {
	codec  protocol.MPCEnvelopeCodec
	rounds protocol.MPCEnvelopeSignatures
	store  storage.UnitOfWork
	trust  Trust
	auth   OperationAuthorizer
	sig    protocol.IdentitySignatures
	host   core.InstanceID
	role   core.NodeRole
	now    func() time.Time
}

func NewGate(s storage.UnitOfWork, t Trust, a OperationAuthorizer, sig protocol.IdentitySignatures, host core.InstanceID, role core.NodeRole, now func() time.Time, codec protocol.MPCEnvelopeCodec, rounds protocol.MPCEnvelopeSignatures) (*Gate, error) {
	if s == nil || t == nil || a == nil || codec == nil || rounds == nil || sig == nil || !host.Valid() || !role.Valid() || now == nil {
		return nil, core.ErrInvalidArgument
	}
	return &Gate{store: s, trust: t, auth: a, sig: sig, host: host, role: role, now: now, codec: codec, rounds: rounds}, nil
}
func (g *Gate) advance(ctx context.Context, pid, id string, from, to m.State, verify func(m.Record) error) (out m.Record, err error) {
	if g == nil || ctx == nil || !m.ValidSessionID(id) || !m.ValidSessionID(pid) {
		return out, core.ErrAuthorizationDenied
	}
	err = g.localTx(ctx, func(tx storage.TxPorts) error {
		rec, e := tx.MPCSessions().Get(tx.Context(), id)
		if e != nil {
			return e
		}
		old := rec.Record
		d := old.Descriptor
		now := identity.MessageTime(g.now().UnixMilli())
		own := d.Local.Device
		if g.role == core.RolePolicy {
			own = d.Policy.Device
		}
		if own.Instance != g.host || own.Role != g.role || old.State != from || now >= rec.Until || d.ValidateAt(now) != nil {
			return core.ErrAuthorizationDenied
		}
		if verify != nil {
			if e = verify(old); e != nil {
				return e
			}
		}
		if e = g.trust.CheckMPCBinding(tx.Context(), tx, pid, d); e != nil {
			return e
		}
		if e = g.auth.AuthorizeMPC(tx.Context(), tx, d); e != nil {
			return e
		}
		now = identity.MessageTime(g.now().UnixMilli())
		if now >= rec.Until || d.ValidateAt(now) != nil {
			return core.ErrAuthenticationExpired
		}
		if e = ctx.Err(); e != nil {
			return e
		}
		out, e = old.Advance(to, m.NoFailure, identity.MessageDigest{}, now)
		if e != nil {
			return e
		}
		return tx.MPCSessions().CompareAndSet(tx.Context(), old, out)
	})
	if err != nil {
		return m.Record{}, err
	}
	return
}
func (g *Gate) verify(ctx context.Context, pid string, statement peer.CertificateStatement, rec m.Record, proof identity.SignedPeerEnvelope, ack bool) error {
	d := rec.Descriptor
	sender := d.Local.Device
	if ack {
		sender = d.Policy.Device
	}
	if e := g.checkStatement(pid, statement, d, sender.Instance); e != nil {
		return e
	}
	expected, e := m.HandshakeMessage(rec, ack)
	if e != nil || proof.Message != expected {
		return core.ErrAuthenticationFailed
	}
	return g.sig.VerifyPeerEnvelope(ctx, sender.Key.PublicKey, proof)
}
func (g *Gate) checkStatement(pid string, statement peer.CertificateStatement, d m.Descriptor, issuer core.InstanceID) error {
	now := identity.MessageTime(g.now().UnixMilli())
	if statement.Validate() != nil || statement.PairingID != pid || statement.Environment != d.Scope.Environment || statement.Issuer != issuer || statement.Devices.Local != d.Local.Device || statement.Devices.Policy != d.Policy.Device || now < statement.NotBefore || now >= statement.NotAfter {
		return core.ErrAuthenticationFailed
	}
	return nil
}
func (g *Gate) PolicyBegin(ctx context.Context, pid, id string, statement peer.CertificateStatement, proof identity.SignedPeerEnvelope) (m.Record, error) {
	if g == nil || g.role != core.RolePolicy {
		return m.Record{}, core.ErrAuthorizationDenied
	}
	return g.advance(ctx, pid, id, m.Created, m.Opening, func(r m.Record) error { return g.verify(ctx, pid, statement, r, proof, false) })
}
func (g *Gate) Proof(ctx context.Context, pid string, r m.Record) (identity.SignedPeerEnvelope, error) {
	return g.trust.SignMPCHandshake(ctx, pid, r, g.role == core.RolePolicy)
}
func (g *Gate) PolicyAuthenticated(ctx context.Context, pid string, r m.Record) (m.Record, error) {
	if g == nil || g.role != core.RolePolicy {
		return m.Record{}, core.ErrAuthorizationDenied
	}
	return g.advance(ctx, pid, r.Descriptor.Scope.SessionID, m.Opening, m.Authenticated, func(current m.Record) error {
		if current != r {
			return core.ErrVersionConflict
		}
		return nil
	})
}

// After an ambiguous handshake, only this opening's own live record can
// advance to UNKNOWN. No recovery creates another session or releases its key.
func (g *Gate) Disconnected(ctx context.Context, owned m.Record) error {
	return g.uncertain(ctx, owned, m.DeliveryUnknown)
}
func (g *Gate) uncertain(ctx context.Context, owned m.Record, reason m.Failure) error {
	if g == nil || ctx == nil || owned.Validate() != nil || (owned.State != m.Opening && owned.State != m.Authenticated) {
		return core.ErrInvalidArgument
	}
	return g.localTx(ctx, func(tx storage.TxPorts) error {
		cur, e := tx.MPCSessions().Get(tx.Context(), owned.Descriptor.Scope.SessionID)
		if e != nil {
			return e
		}
		if cur.Record.Descriptor != owned.Descriptor || cur.Record.DescriptorHash != owned.DescriptorHash || cur.Record.Version < owned.Version {
			return core.ErrScopeMismatch
		}
		if cur.Record.State.Terminal() {
			return nil
		}
		now := identity.MessageTime(g.now().UnixMilli())
		if reason == m.DeliveryUnknown && now >= cur.Until {
			reason = m.LeaseExpired
		}
		next, e := cur.Record.Advance(m.Unknown, reason, identity.MessageDigest{}, now)
		if e != nil {
			return e
		}
		return tx.MPCSessions().CompareAndSet(tx.Context(), cur.Record, next)
	})
}

func (g *Gate) LocalBegin(ctx context.Context, pid string, d m.Descriptor) (m.Record, error) {
	if g == nil || g.role != core.RoleLocal || d.Validate() != nil {
		return m.Record{}, core.ErrAuthorizationDenied
	}
	return g.advance(ctx, pid, d.Scope.SessionID, m.Created, m.Opening, func(r m.Record) error {
		if r.Descriptor != d {
			return core.ErrScopeMismatch
		}
		return nil
	})
}
func (g *Gate) LocalAuthenticated(ctx context.Context, pid string, opening m.Record, statement peer.CertificateStatement, ack identity.SignedPeerEnvelope) (m.Record, error) {
	if g == nil || g.role != core.RoleLocal {
		return m.Record{}, core.ErrAuthorizationDenied
	}
	return g.advance(ctx, pid, opening.Descriptor.Scope.SessionID, m.Opening, m.Authenticated, func(r m.Record) error {
		if r != opening {
			return core.ErrVersionConflict
		}
		return g.verify(ctx, pid, statement, r, ack, true)
	})
}
func (g *Gate) Deadline(ctx context.Context, r m.Record) (deadline time.Time, err error) {
	err = g.localTx(ctx, func(tx storage.TxPorts) error {
		cur, e := tx.MPCSessions().Get(tx.Context(), r.Descriptor.Scope.SessionID)
		if e != nil {
			return e
		}
		if cur.Record != r {
			return core.ErrVersionConflict
		}
		deadline = time.UnixMilli(int64(cur.Until))
		if !g.now().Before(deadline) {
			return core.ErrAuthenticationExpired
		}
		return nil
	})
	if err != nil {
		return time.Time{}, err
	}
	return deadline, nil
}
