package pairing

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	base "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

// B's Owner command binds the Agent proof and the paired A's device receipt.
type PolicyInstallation struct {
	Proof       []byte `json:"proof"`
	Reservation []byte `json:"reservation"`
}

func (s *Sessions) reservePolicy(ctx context.Context, lease secret.InstanceUnlockLease, q m.OwnerRequest) (m.Result, error) {
	if s.d.Role != core.RoleLocal {
		return m.Result{}, core.ErrAuthorizationDenied
	}
	if e := s.enter(ctx); e != nil {
		return m.Result{}, e
	}
	defer s.leave()
	p, e := s.peerOwner(ctx, q, identity.ActionPolicyReserve)
	if e != nil {
		return m.Result{}, e
	}
	h, e := s.device(ctx, lease)
	if e != nil {
		return m.Result{}, e
	}
	defer h.Destroy()
	b := q.Body
	// The reservation binds the complete install proposal, including its operation ID.
	install := b
	install.Action = m.PolicyInstall
	signed, e := s.d.Policies.DecodeSignedManifest(b.Payload)
	if e != nil {
		return m.Result{}, e
	}
	f := signed.Manifest.Fields()
	// B verifies its authoritative version transition and Agent proof at commit. Its
	// previous policy may not have reached A when the Owner requests the next grant.
	validate := func(c context.Context, tx storage.TxPorts) error {
		a, e := s.approval(c, tx, b.PairingID, h.Identity())
		if e != nil {
			return e
		}
		_, binding, e := s.activeWallet(c, tx, b.PairingID, b.WalletID)
		if e != nil {
			return e
		}
		install.Instance = a.Devices.Policy.Instance
		if binding.Binding.Devices.Local.Instance != b.Instance || f.Scope != binding.policyScope() || f.PolicyVersion != b.Version {
			return core.ErrScopeMismatch
		}
		owner, e := tx.Identity().GetActiveOwner(c, b.Instance)
		if e != nil {
			return e
		}
		if f.OwnerKeyID != owner.Key.KeyID || f.OwnerCredentialVersion != owner.Ref.CredentialVersion {
			return core.ErrAuthenticationFailed
		}
		return s.d.PolicySignatures.VerifyPolicyManifest(c, owner.Key.PublicKey, signed)
	}
	e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error { return validate(tx.Context(), tx) })
	if e != nil {
		return m.Result{}, e
	}
	digest, e := s.d.PeerCodec.HashPeerCommand(install)
	if e != nil {
		return m.Result{}, e
	}
	head := m.Head{Instance: b.Instance, Kind: m.PolicyReservation, ID: string(b.OperationID)}
	rec, e := s.signRecord(ctx, h, head, b.PairingID, "RESERVED", digest[:], p.ProofHash(), string(b.OperationID))
	if e != nil {
		return m.Result{}, e
	}
	wire, e := encodeSignedPeerRecord(s.d.PeerCodec, s.d.Identity, rec)
	if e != nil {
		return m.Result{}, e
	}
	return s.ownerResult(ctx, p, q, func(c context.Context, tx storage.TxPorts) error {
		if e := validate(c, tx); e != nil {
			return e
		}
		if e = tx.Identity().ReserveAgentWallet(c, core.WalletRef{InstanceID: b.Instance, WalletID: b.WalletID}, f.Agent.Key, b.OperationID, b.Version); e != nil {
			return e
		}
		return tx.Peering().Append(c, head, rec)
	}, m.Result{State: "RESERVED", Receipt: wire, Version: b.Version})
}
func (s *Sessions) verifyReservation(ctx context.Context, h identity.DeviceKeyHandle, b m.Command) ([]byte, error) {
	if s.d.Role != core.RolePolicy {
		return nil, core.ErrAuthorizationDenied
	}
	var input PolicyInstallation
	if json.Unmarshal(b.Possession, &input) != nil || len(input.Reservation) == 0 {
		return nil, core.ErrAuthorizationDenied
	}
	var receipt m.SignedRecord
	e := s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		a, e := s.approval(tx.Context(), tx, b.PairingID, h.Identity())
		if e != nil {
			return e
		}
		receipt, e = s.verifyRemoteRecord(ctx, a, input.Reservation, m.PolicyReservation, string(b.OperationID))
		return e
	})
	if e != nil {
		return nil, e
	}
	b.Possession = input.Proof
	digest, e := s.d.PeerCodec.HashPeerCommand(b)
	if e != nil || receipt.Body.State != "RESERVED" || !bytes.Equal(receipt.Body.Payload, digest[:]) {
		return nil, core.ErrScopeMismatch
	}
	return input.Proof, nil
}

// B permanently fences a specific uncommitted install before A can drop the hold.
// The B receipt carries the paired A's original signed reservation.
func (s *Sessions) cancelReservation(ctx context.Context, lease secret.InstanceUnlockLease, q m.OwnerRequest) (m.Result, error) {
	b := q.Body
	fence := b.Action == m.PolicyFence
	if fence != (s.d.Role == core.RolePolicy) {
		return m.Result{}, core.ErrScopeMismatch
	}
	owner, e := s.peerOwner(ctx, q, identity.APIAction(b.Action))
	if e != nil {
		return m.Result{}, e
	}
	h, e := s.device(ctx, lease)
	if e != nil {
		return m.Result{}, e
	}
	defer h.Destroy()
	foreign, e := decodeSignedPeerRecord(s.d.PeerCodec, s.d.Identity, b.Payload)
	if e != nil {
		return m.Result{}, e
	}
	op := foreign.Body.ID
	kind := m.PolicyReservation
	if !fence {
		kind = m.PolicyFenced
	}
	if op == string(b.OperationID) {
		return m.Result{}, core.ErrInvalidArgument
	}
	var a base.Authorization
	e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		var e error
		a, e = s.approval(tx.Context(), tx, b.PairingID, h.Identity())
		return e
	})
	if e != nil {
		return m.Result{}, e
	}
	foreign, e = s.verifyRemoteRecord(ctx, a, b.Payload, kind, op)
	if e != nil {
		return m.Result{}, e
	}
	head := m.Head{Instance: b.Instance, Kind: m.PolicyFenced, ID: op}
	var marker m.SignedRecord
	out := m.Result{State: "RELEASED"}
	if fence {
		marker, e = s.signRecordFor(ctx, h, head, a, "ABORTED", b.Payload, owner.ProofHash(), string(b.OperationID))
		if e != nil {
			return m.Result{}, e
		}
		out.State = "ABORTED"
		out.Receipt, e = encodeSignedPeerRecord(s.d.PeerCodec, s.d.Identity, marker)
		if e != nil {
			return m.Result{}, e
		}
	}
	return s.ownerResult(ctx, owner, q, func(c context.Context, tx storage.TxPorts) error {
		if e := s.current(c, tx, owner, h.Identity()); e != nil {
			return e
		}
		active, e := s.approval(c, tx, b.PairingID, h.Identity())
		if e != nil || active.Devices != a.Devices {
			return core.ErrScopeMismatch
		}
		if fence {
			_, e := tx.Operations().Get(c, core.OperationRef{Scope: core.OperationScope{InstanceID: b.Instance}, OperationID: core.OperationID(op)})
			if e == nil {
				return core.ErrVersionConflict
			}
			if !errors.Is(e, core.ErrNotFound) {
				return e
			}
			return tx.Peering().Append(c, head, marker)
		}
		original, e := tx.Peering().Get(c, b.Instance, m.PolicyReservation, op)
		if e != nil {
			return e
		}
		wire, e := encodeSignedPeerRecord(s.d.PeerCodec, s.d.Identity, original)
		if e != nil || foreign.Body.State != "ABORTED" || !bytes.Equal(wire, foreign.Body.Payload) {
			return core.ErrScopeMismatch
		}
		return tx.Identity().ReleaseAgentReservation(c, b.Instance, core.OperationID(op))
	}, out)
}
