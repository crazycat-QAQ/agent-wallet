package pairing

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	base "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

// Verify in the caller's session CAS transaction, including device revocations
// and newer remote generations. No second table of trusted wallet bindings.
func (s *Sessions) CheckMPCBinding(ctx context.Context, tx storage.TxPorts, pid string, d m.Descriptor) error {
	if s == nil || tx == nil || d.Validate() != nil {
		return core.ErrAuthorizationDenied
	}
	own := d.Local.Device
	if s.d.Role == core.RolePolicy {
		own = d.Policy.Device
	}
	if s.d.Instance != own.Instance || s.d.Environment != d.Scope.Environment {
		return core.ErrScopeMismatch
	}
	cred, e := tx.Identity().GetActiveDevice(ctx, identity.DeviceSubjectRef{InstanceID: s.d.Instance, DeviceID: own.DeviceID})
	if e != nil {
		return e
	}
	if cred.SubjectInstanceID != own.Instance || cred.Key != own.Key || cred.Ref.CredentialVersion != own.CredentialVersion || cred.NodeRole != s.d.Role {
		return core.ErrAuthorizationDenied
	}
	device := identity.DeviceIdentity{ID: own.DeviceID, InstanceID: own.Instance, NodeRole: s.d.Role, Environment: s.d.Environment, PublicKey: own.Key.PublicKey, KeyID: own.Key.KeyID, CredentialVersion: core.StateVersion(own.CredentialVersion)}
	a, e := s.approval(ctx, tx, pid, device)
	if e != nil {
		return e
	}
	if d.Scope.Operation.AuthorizationKind == "owner_recovery" && d.Scope.Operation.Kind == m.Sign {
		ref := core.WalletRef{InstanceID: s.d.Instance, WalletID: d.Scope.WalletID}
		v, e := tx.DeviceRecovery().Cancellation(ctx, ref, d.Scope.Operation.RequestID)
		if e != nil {
			return e
		}
		n := &TaskParticipant{s: s}
		x, op, cfg, e := n.recoveryGeneration(ctx, tx, ref)
		if e != nil || v.Batch.Config != cfg || op.Grant.Body.PairingID != pid {
			return core.ErrAuthorizationDenied
		}
		expected, grant, e := n.rebuiltSign(ctx, tx, d.Scope.Operation.RequestID)
		if e != nil || expected != d {
			return core.ErrScopeMismatch
		}
		if _, e = n.checkedCancelPlan(v, grant); e != nil {
			return e
		}
		return n.replacementBinding(ctx, tx, pid, d, x.Intent)
	}
	if d.Scope.Operation.Kind == m.Refresh {
		x, err := tx.DeviceRecovery().Replacement(ctx, core.WalletRef{InstanceID: s.d.Instance, WalletID: d.Scope.WalletID})
		if err == nil {
			if x.Confirmed {
				done, e := tx.Peering().Get(ctx, s.d.Instance, model.RecoveryCompleted, string(x.Intent.Freeze.ID))
				if e != nil || done.Body.PairingID != pid {
					return core.ErrAuthorizationDenied
				}
			} else {
				if x.Session != d.Scope.SessionID {
					return core.ErrAuthorizationDenied
				}
				return (&TaskParticipant{s: s}).replacementBinding(ctx, tx, pid, d, x.Intent)
			}
		}
		if err != nil && !errors.Is(err, core.ErrNotFound) {
			return err
		}
	}
	_, w, e := s.activeWallet(ctx, tx, pid, d.Scope.WalletID)
	if e != nil {
		return e
	}
	rec, e := tx.Peering().Get(ctx, s.d.Instance, model.InstanceBinding, pid)
	if e != nil {
		return e
	}
	var pair instanceState
	if json.Unmarshal(rec.Body.Payload, &pair) != nil || pair.Binding.Devices != a.Devices || w.Binding.Devices != a.Devices {
		return core.ErrScopeMismatch
	}
	hash, e := s.d.Codec.HashInstanceBinding(pair.Binding)
	if e != nil || hash != w.Binding.InstanceBindingHash {
		return core.ErrScopeMismatch
	}
	hash, e = s.d.Codec.HashWalletBinding(w.Binding)
	if e != nil {
		return e
	}
	return d.ValidateForBinding(w.Binding, hash)
}
func (s *Sessions) SignMPCControl(ctx context.Context, lease secret.InstanceUnlockLease, pid string, r m.Record, ack bool) (identity.SignedPeerEnvelope, error) {
	var zero identity.SignedPeerEnvelope
	if s == nil || r.State != m.Opening || (s.d.Role == core.RolePolicy) != ack {
		return zero, core.ErrAuthorizationDenied
	}
	h, e := s.device(ctx, lease)
	if e != nil {
		return zero, e
	}
	defer h.Destroy()
	e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		stored, e := tx.MPCSessions().Get(tx.Context(), r.Descriptor.Scope.SessionID)
		if e != nil {
			return e
		}
		now := identity.MessageTime(s.d.Now().UnixMilli())
		if stored.Record != r || now >= stored.Until || r.Descriptor.ValidateAt(now) != nil {
			return core.ErrAuthorizationDenied
		}
		return s.CheckMPCBinding(tx.Context(), tx, pid, r.Descriptor)
	})
	if e != nil {
		return zero, e
	}
	msg, e := m.HandshakeMessage(r, ack)
	if e != nil {
		return zero, e
	}
	if msg.SenderDeviceID != h.Identity().DeviceID() || msg.Header.KeyID != h.Identity().KeyID || msg.Header.CredentialVersion != h.Identity().CredentialVersion {
		return zero, core.ErrScopeMismatch
	}
	return h.SignPeerEnvelope(ctx, msg)
}

func (s *Sessions) RoundDevice(ctx context.Context, lease secret.InstanceUnlockLease, d m.Descriptor) error {
	if lease.Validate() != nil || lease.InstanceID != s.d.Instance {
		return core.ErrInstanceSealed
	}
	if s.d.LiveDeviceIdentity == nil {
		// Older hosts can still establish liveness using their device service.
		h, err := s.device(ctx, lease)
		if err != nil {
			return err
		}
		defer h.Destroy()
		return s.checkDevices(base.Devices{Local: d.Local.Device, Policy: d.Policy.Device}, h.Identity())
	}
	device, err := s.d.LiveDeviceIdentity(ctx, lease)
	if err != nil {
		return err
	}
	if device.InstanceID != s.d.Instance || device.Environment != s.d.Environment || device.NodeRole != s.d.Role {
		return core.ErrScopeMismatch
	}
	return s.checkDevices(base.Devices{Local: d.Local.Device, Policy: d.Policy.Device}, device)
}
func (s *Sessions) SignMPCRound(ctx context.Context, lease secret.InstanceUnlockLease, pid string, h m.Header, p []byte) (m.Envelope, error) {
	if s == nil || s.d.RoundSigner == nil {
		return m.Envelope{}, core.ErrIdentityUnavailable
	}
	e := s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		call := tx.Context()
		stored, err := tx.MPCSessions().Get(call, h.Scope.SessionID)
		if err != nil {
			return err
		}
		if stored.Record.State != m.Running {
			return core.ErrInvalidTransition
		}
		if err = s.CheckMPCBinding(call, tx, pid, stored.Record.Descriptor); err != nil {
			return err
		}
		now := identity.MessageTime(s.d.Now().UnixMilli())
		if now >= stored.Until || now < stored.Record.UpdatedAt {
			return core.ErrAuthenticationExpired
		}
		return stored.Record.Descriptor.ValidateHeader(h, s.d.Role, now)
	})
	if e != nil {
		return m.Envelope{}, e
	}
	return s.d.RoundSigner.SignRound(ctx, lease, h, p)
}

// Sign an opening stop only after committing the matching durable fence.
func (s *Sessions) SignOpeningStop(ctx context.Context, lease secret.InstanceUnlockLease, pid string, r m.Record, c m.Control) (identity.SignedPeerEnvelope, error) {
	var zero identity.SignedPeerEnvelope
	msg, e := c.Message(r, s.d.Role)
	if e != nil {
		return zero, e
	}
	h, e := s.device(ctx, lease)
	if e != nil {
		return zero, e
	}
	defer h.Destroy()
	if msg.SenderDeviceID != h.Identity().DeviceID() || msg.Header.KeyID != h.Identity().KeyID || msg.Header.CredentialVersion != h.Identity().CredentialVersion {
		return zero, core.ErrScopeMismatch
	}
	e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		stored, e := tx.MPCSessions().Get(tx.Context(), r.Descriptor.Scope.SessionID)
		if e != nil {
			return e
		}
		if stored.Record != r {
			return core.ErrVersionConflict
		}
		now := identity.MessageTime(s.d.Now().UnixMilli())
		if now < c.Issued || now >= c.Expiry {
			return core.ErrAuthenticationExpired
		}
		if e = tx.MPCSessions().CheckFence(tx.Context(), r.Descriptor.Scope.SessionID, c); e != nil {
			return e
		}
		return s.CheckMPCBinding(tx.Context(), tx, pid, r.Descriptor)
	})
	if e != nil {
		return zero, e
	}
	return h.SignPeerEnvelope(ctx, msg)
}
