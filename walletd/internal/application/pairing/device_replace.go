package pairing

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	p "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	peer "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	rm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/recovery"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	sm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/storage"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

type ReplaceBackend interface {
	Install(context.Context, *TaskParticipant, secret.InstanceUnlockLease, storage.RefreshOperation, rm.Transfer, wallet.ConfigBackup, secret.SecretBytes, secret.SecretBytes) error
	Available(string) bool
	CloseReplacement(string)
}

func (n *TaskParticipant) replacementBinding(c context.Context, tx storage.TxPorts, pid string, d m.Descriptor, v rm.Transfer) error {
	s := n.s
	h, e := s.d.Codec.HashWalletBinding(v.Binding)
	if e != nil {
		return e
	}
	if e = d.ValidateForBinding(v.Binding, h); e != nil {
		return e
	}
	ir, e := tx.Peering().Get(c, s.d.Instance, peer.InstanceBinding, pid)
	if e != nil {
		return e
	}
	var st instanceState
	if ir.Body.State != "ACTIVE" || json.Unmarshal(ir.Body.Payload, &st) != nil || st.Binding.Devices != v.Binding.Devices {
		return core.ErrAuthorizationDenied
	}
	ih, e := s.d.Codec.HashInstanceBinding(st.Binding)
	if e != nil || v.Binding.InstanceBindingHash != ih {
		return core.ErrScopeMismatch
	}
	own := d.Local.Device
	if s.d.Role == core.RolePolicy {
		own = d.Policy.Device
	}
	cred, e := tx.Identity().GetActiveDevice(c, identity.DeviceSubjectRef{InstanceID: s.d.Instance, DeviceID: own.DeviceID})
	if e != nil || cred.Key != own.Key || cred.Ref.CredentialVersion != own.CredentialVersion || own.Instance != s.d.Instance {
		return core.ErrAuthorizationDenied
	}
	_, e = s.approval(c, tx, pid, identity.DeviceIdentity{ID: own.DeviceID, InstanceID: own.Instance, NodeRole: own.Role, Environment: d.Scope.Environment, PublicKey: own.Key.PublicKey, KeyID: own.Key.KeyID, CredentialVersion: core.StateVersion(own.CredentialVersion)})
	return e
}
func (n *TaskParticipant) checkReplacement(c context.Context, tx storage.TxPorts, v storage.RefreshOperation, x rm.Transfer, fresh bool) error {
	b := v.Grant.Body
	d := v.Descriptor
	proof := v.Grant.Proof
	msg := proof.Message
	hash, e := n.s.d.PeerCodec.HashPeerCommand(b)
	if e != nil {
		return e
	}
	codec, ok := n.s.d.Identity.(interface {
		DecodeTransfer([]byte) (rm.Transfer, error)
	})
	if !ok {
		return core.ErrAuthorizationUnavailable
	}
	signed, e := codec.DecodeTransfer(b.Payload)
	if e != nil || signed != x {
		return core.ErrScopeMismatch
	}
	if x.Validate() != nil || b.Action != peer.ReplaceLocal || b.OperationID != core.OperationID(d.Scope.SessionID) || len(b.Possession) != 64 || b.Instance != x.Freeze.NewLocal.Instance || b.WalletID != x.Freeze.Wallet || b.Environment != x.Freeze.Environment || b.Version != x.Binding.Version || b.PairingID == x.Freeze.Pair || proof.Validate() != nil || msg.Header.BodyType != "mpc.recovery.replace.v1" || msg.Header.Environment != b.Environment || msg.Header.Resource != (identity.MessageResource{Kind: identity.ResourceWallet, InstanceID: b.Instance, WalletID: b.WalletID}) || msg.Header.BodyHash != hash || msg.CommandSequence != 1 || msg.MessageID != string(b.OperationID) || msg.Request.RequestID != msg.MessageID || msg.Request.IdempotencyKey != msg.MessageID || d.CreatedAt != msg.IssuedAt || d.ExpiresAt != msg.Expiry || d.Scope.Operation.OwnerCommandHash != hash || d.Scope.Operation.RefreshSessionID != d.Scope.SessionID || d.Scope.Operation.OldActiveConfigID != hex.EncodeToString(x.Freeze.Config[:]) {
		return core.ErrScopeMismatch
	}
	if e = n.s.verifyTaskOwner(c, tx, proof); e != nil {
		return e
	}
	if fresh {
		if e = d.ValidateAt(identity.MessageTime(n.s.d.Now().UnixMilli())); e != nil {
			return e
		}
	}
	return n.replacementBinding(c, tx, b.PairingID, d, x)
}
func (n *TaskParticipant) replace(ctx context.Context, q peer.OwnerRequest, box, packet []byte) (out peer.Result, err error) {
	ctx = storage.PeerAdmission(ctx)
	s := n.s
	b := q.Body
	backend, ok := s.d.Refresh.(ReplaceBackend)
	if !ok {
		return out, core.ErrAuthorizationUnavailable
	}
	x, e := s.d.Identity.(interface {
		DecodeTransfer([]byte) (rm.Transfer, error)
	}).DecodeTransfer(b.Payload)
	if e != nil {
		return out, e
	}
	if !m.ValidSessionID(string(b.OperationID)) || len(b.Possession) != 64 {
		return out, core.ErrInvalidArgument
	}
	pin, e := p.SealedRecipient(box)
	off := 0
	if s.d.Role == core.RolePolicy {
		off = 32
	}
	dig := sha256.Sum256(box)
	if e != nil || pin.Version != s.d.RecipientVersion || !bytes.Equal(dig[:], b.Possession[off:off+32]) {
		return out, core.ErrAuthenticationFailed
	}
	var pkg wallet.ConfigBackup
	if s.d.Role == core.RoleLocal {
		pkg, e = wallet.NewConfigBackup(packet)
		if e != nil {
			return out, e
		}
		hash := pkg.Hash()
		if hex.EncodeToString(hash[:]) != x.Package {
			return out, core.ErrScopeMismatch
		}
	} else if len(packet) != 0 {
		return out, core.ErrInvalidArgument
	}
	hash, e := s.d.PeerCodec.HashPeerCommand(b)
	if e != nil {
		return out, e
	}
	bh, e := s.d.Codec.HashWalletBinding(x.Binding)
	if e != nil {
		return out, e
	}
	scope := m.Scope{ProtocolVersion: 1, ProtocolID: x.Binding.ProtocolID, Environment: b.Environment, WalletID: b.WalletID, KeyRef: x.Binding.KeyRef, SessionID: string(b.OperationID), WalletBindingVersion: x.Binding.Version, WalletBindingHash: bh, ParticipantSet: x.Binding.ParticipantSet, Operation: m.OperationContext{Kind: m.Refresh, OldActiveConfigID: hex.EncodeToString(x.Freeze.Config[:]), RefreshSessionID: string(b.OperationID), OwnerCommandHash: hash}}
	d := m.Descriptor{Scope: scope, Local: m.Participant{Device: x.Binding.Devices.Local, PartyID: x.Binding.LocalPartyID}, Policy: m.Participant{Device: x.Binding.Devices.Policy, PartyID: x.Binding.PolicyPartyID}, Coordinator: b.Instance, CreatedAt: q.Proof.Message.IssuedAt, ExpiresAt: q.Proof.Message.Expiry}
	v := storage.RefreshOperation{Grant: q, Descriptor: d, Creation: x.Source.Creation}
	ref := core.WalletRef{InstanceID: s.d.Instance, WalletID: b.WalletID}
	done := false
	e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		old, e := tx.DeviceRecovery().Replacement(c, ref)
		if e == nil {
			if old.Session != scope.SessionID || old.Intent != x {
				return core.ErrIdempotencyConflict
			}
			r, e := tx.Refresh().Get(c, old.Session)
			if e != nil || r.Grant.Proof != q.Proof {
				return core.ErrScopeMismatch
			}
			done = old.Confirmed
			return n.checkReplacement(c, tx, v, x, false)
		}
		if !errors.Is(e, core.ErrNotFound) {
			return e
		}
		if e = n.checkReplacement(c, tx, v, x, true); e != nil {
			return e
		}
		if s.d.Role == core.RolePolicy {
			fr, e := tx.DeviceRecovery().Get(c, ref)
			if e != nil || fr.Freeze != x.Freeze || fr.OldLocal.Instance != x.Source.LocalInstance {
				return core.ErrScopeMismatch
			}
			source, mat, e := tx.MPCConfigs().ActiveSource(c, ref)
			if e != nil {
				return e
			}
			if mat.Config != x.Freeze.Config {
				return core.ErrVersionConflict
			}
			if mat.Config != x.Source.Config {
				source, mat, e = tx.Refresh().Archived(c, ref, storage.ArchivedConfig{Config: x.Source.Config})
				if e != nil {
					return e
				}
			}
			if mat.Public.Root != x.Source.Root || mat.Public.Chain != x.Source.Chain || source.Descriptor.Scope.SessionID != x.Source.Session || source.Descriptor.Local.Device != fr.OldLocal || source.Descriptor.Policy.Device != d.Policy.Device {
				return core.ErrScopeMismatch
			}
			task, e := tx.OwnerTasks().Get(c, s.d.Instance, x.Source.Creation)
			if e != nil || task.Task.BackupFor(core.RolePolicy) != x.PolicyProtection || task.Task.BackupFor(core.RoleLocal) != x.Source.Protection {
				return core.ErrScopeMismatch
			}
		} else {
			now := s.d.Now().UTC()
			if e := tx.Wallets().Create(c, sm.WalletMetadata{Ref: ref, Mode: core.WalletMPC2of2, State: core.WalletCreatePending, RecordVersion: core.RecordVersion{Version: 1, CreatedAt: now, UpdatedAt: now}}); e != nil {
				return e
			}
		}
		if e = tx.DeviceRecovery().Begin(c, ref, storage.Replacement{Session: scope.SessionID, Intent: x}); e != nil {
			return e
		}
		if _, e = tx.MPCSessions().Create(c, d, d.ExpiresAt); e != nil {
			return e
		}
		return tx.Refresh().Create(c, v)
	})
	if e != nil {
		return out, e
	}
	if done {
		return peer.Result{State: "DEVICE_REPLACED_RECOVERY_LOCKED", Hash: scope.SessionID}, nil
	}
	lease, e := n.lease(ctx)
	if e != nil {
		return out, e
	}
	draft := b
	draft.Possession = nil
	base, e := s.d.PeerCodec.HashPeerCommand(draft)
	if e != nil {
		return out, e
	}
	info, e := peer.RefreshInputInfo(base, s.d.Role, pin)
	if e != nil {
		return out, e
	}
	e = s.d.OpenInput(ctx, lease, pin, info, box[36:], func(c context.Context, pwd, key secret.SecretBytes) error {
		if pwd.Len() == 0 || key.Len() != 32 {
			return core.ErrInvalidArgument
		}
		return backend.Install(c, n, lease, v, x, pkg, pwd, key)
	})
	if e != nil {
		return out, e
	}
	return peer.Result{State: "REPLACEMENT_STAGED", Hash: scope.SessionID}, nil
}
