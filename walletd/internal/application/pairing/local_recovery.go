package pairing

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	peer "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	r "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/recovery"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

type FreezeCodec interface {
	HashFreeze(r.Freeze) (identity.MessageDigest, error)
}

func (n *TaskParticipant) FreezeLocal(ctx context.Context, f r.Freeze, proof identity.SignedRecoveryCommand) (out peer.Result, err error) {
	ctx = storage.PeerAdmission(ctx)
	s := n.s
	ref := core.WalletRef{InstanceID: f.Policy, WalletID: f.Wallet}
	ic, ok := s.d.Identity.(FreezeCodec)
	if !ok || s.d.Role != core.RolePolicy || f.Validate() != nil || f.Policy != s.d.Instance || f.Environment != s.d.Environment {
		return out, core.ErrScopeMismatch
	}
	hash, e := ic.HashFreeze(f)
	if e != nil {
		return out, e
	}
	msg := proof.Message
	target := identity.MessageResource{Kind: identity.ResourceWallet, InstanceID: f.Policy, WalletID: f.Wallet}
	if msg.Header.BodyHash != hash || msg.Header.BodyType != "recovery.start.v1" || msg.Header.Resource != target || msg.Header.Environment != f.Environment || msg.Request.RequestID != string(f.ID) || msg.Request.IdempotencyKey != string(f.ID) {
		return out, core.ErrAuthenticationFailed
	}
	p, e := s.d.Authenticate.VerifyRecoveryCommand(ctx, proof)
	if e != nil {
		return out, e
	}
	if e = s.d.Authorize.Authorize(ctx, p, identity.ActionRecoveryStart, target); e != nil {
		return out, e
	}
	h, e := n.device(ctx)
	if e != nil {
		return out, e
	}
	defer h.Destroy()
	row, st, e := s.walletRecord(ctx, f.Wallet)
	if e != nil {
		return out, e
	}
	bh, e := s.d.Codec.HashWalletBinding(st.Binding)
	if e != nil || bh != f.Binding || row.Body.PairingID != f.Pair || st.Binding.Version != f.BindingVersion || st.Binding.KeyRef != f.KeyRef || f.NewLocal.Key.KeyID == st.Binding.Devices.Local.Key.KeyID || f.NewLocal.Key.KeyID == st.Binding.Devices.Policy.Key.KeyID || f.NewLocal.Instance == st.Binding.Devices.Local.Instance {
		return out, core.ErrScopeMismatch
	}
	if _, e = s.d.Signatures.ParsePublicKey(f.NewLocal.Key.PublicKey[:]); e != nil {
		return out, e
	}
	var revoked recordEffect
	if row.Body.State == "ACTIVE" {
		revoked, e = s.prepareWalletRecord(ctx, h, st, f.Pair, "REVOKED", nil, p.ProofHash(), string(f.ID))
		if e != nil {
			return out, e
		}
	}
	replay, e := s.d.Replay.Execute(ctx, p, identity.ReplayExecution{OperationID: f.ID, BodyType: msg.Header.BodyType, BodyHash: hash}, func(c context.Context, tx storage.TxPorts, _ core.OperationRef) ([]byte, error) {
		if e := s.current(c, tx, p, h.Identity()); e != nil {
			return nil, e
		}
		if e := tx.AuthorityStateRecoveryGuard().CheckSigning(c, core.RolePolicy); e != nil {
			return nil, e
		}
		if row.Body.State != "ACTIVE" {
			return nil, core.ErrInvalidTransition
		}
		unresolved, x := tx.Refresh().Locked(c, ref)
		if x != nil {
			return nil, x
		}
		if unresolved {
			return nil, core.ErrWalletCreationUncertain
		}
		_, mat, e := tx.MPCConfigs().ActiveSource(c, ref)
		if e != nil {
			return nil, e
		}
		if mat.Config != f.Config {
			return nil, core.ErrVersionConflict
		}
		if _, e = verifiedQuota(c, tx, quota.Scope{Environment: f.Environment, Wallet: ref}); e != nil {
			return nil, e
		}
		w, e := tx.Wallets().Get(c, ref)
		if e != nil {
			return nil, e
		}
		var record = r.DeviceRecovery{Freeze: f, Proof: proof, OldLocal: st.Binding.Devices.Local}
		// A newly created wallet can legitimately have no Agent policy yet.
		policyRecord, e := tx.Peering().Get(c, s.d.Instance, peer.PolicyRecord, string(f.Wallet))
		if e == nil {
			var manifest policyState
			if json.Unmarshal(policyRecord.Body.Payload, &manifest) != nil {
				return nil, core.ErrStorageFailure
			}
			signed, e := s.d.Policies.DecodeSignedManifest(manifest.Manifest)
			if e != nil {
				return nil, e
			}
			a := signed.Manifest.Fields().Agent
			record.AgentID = string(a.AgentID)
			record.AgentVersion = core.StateVersion(a.BindingVersion)
		} else if !errors.Is(e, core.ErrNotFound) {
			return nil, e
		}
		if e = s.applyEffects(c, tx, []recordEffect{revoked}); e != nil {
			return nil, e
		}
		if _, e = tx.Peering().LockWallet(c, ref, w.Version, s.d.Now().UTC()); e != nil {
			return nil, e
		}
		if e = tx.DeviceRecovery().Freeze(c, record); e != nil {
			return nil, e
		}
		return json.Marshal(peer.Result{State: "RECOVERY_LOCKED", Hash: string(f.ID), Version: f.BindingVersion})
	})
	if e != nil {
		return out, e
	}
	if json.Unmarshal(replay.Operation.Result, &out) != nil || out.Hash != string(f.ID) || out.State != "RECOVERY_LOCKED" {
		return peer.Result{}, core.ErrStorageFailure
	}
	if e = s.d.Refresh.Drain(ctx, ref); e != nil {
		return peer.Result{}, e
	}
	return out, nil
}

func (n *TaskParticipant) ReplaceLocal(c context.Context, q peer.OwnerRequest, box, packet []byte) (peer.Result, error) {
	return n.replace(c, q, box, packet)
}

func (n *TaskParticipant) ReplaceRemote(c context.Context, q peer.OwnerRequest, box []byte, t r.Permit) (peer.Result, error) {
	if n.s.d.Role != core.RoleLocal || q.Body.Action != peer.ReplaceLocal {
		return peer.Result{}, core.ErrScopeMismatch
	}
	c = storage.PeerAdmission(c)
	x, e := n.s.d.Identity.(interface {
		DecodeTransfer([]byte) (r.Transfer, error)
	}).DecodeTransfer(q.Body.Payload)
	if e != nil || x.SourceProfile == "" || x.Freeze.NewLocal.Instance != n.s.d.Instance || t.Ticket.Recovery != x.Freeze.ID || t.Ticket.Recipient.DeviceID() != x.Freeze.NewLocal.DeviceID || t.Ticket.Recipient.CredentialVersion != core.StateVersion(x.Freeze.NewLocal.CredentialVersion) || t.Ticket.Recipient.InstanceID != x.Freeze.NewLocal.Instance || t.Ticket.Recipient.PublicKey != x.Freeze.NewLocal.Key.PublicKey || t.Ticket.Object.Package != x.Package || t.Ticket.Source != x.Source.LocalInstance || t.Ticket.Task != x.Source.Session || t.Ticket.Wallet != x.Freeze.Wallet || t.Ticket.Role != core.RoleLocal {
		return peer.Result{}, core.ErrScopeMismatch
	}
	hash, e := n.s.d.PeerCodec.HashPeerCommand(q.Body)
	if e != nil || hash != q.Proof.Message.Header.BodyHash || q.Proof.Message.Header.BodyType != "mpc.recovery.replace.v1" {
		return peer.Result{}, core.ErrAuthenticationFailed
	}
	e = n.s.d.Store.WithinTransaction(c, func(tx storage.TxPorts) error {
		if e := n.s.verifyTaskOwner(tx.Context(), tx, q.Proof); e != nil {
			return e
		}
		h := t.Proof.Message.Header
		now := identity.MessageTime(n.s.d.Now().UnixMilli())
		if t.Proof.Validate() != nil || t.Proof.Message.IssuedAt > now || t.Proof.Message.Expiry <= now || h.Environment != x.Freeze.Environment || h.Resource != (identity.MessageResource{Kind: identity.ResourceWallet, InstanceID: t.Ticket.Server, WalletID: x.Freeze.Wallet}) || h.BodyType != "backup.fetch.v1" || h.BodyHash != t.Ticket.Digest() || h.KeyID != q.Proof.Message.Header.KeyID {
			return core.ErrAuthenticationFailed
		}
		return n.s.verifyTaskOwner(tx.Context(), tx, t.Proof)
	})
	if e != nil {
		return peer.Result{}, e
	}
	backend, ok := n.s.d.Refresh.(interface {
		FetchBackup(context.Context, string, r.Permit) (r.Envelope, error)
	})
	if !ok {
		return peer.Result{}, core.ErrAuthorizationUnavailable
	}
	p, e := backend.FetchBackup(c, x.SourceProfile, t)
	if e != nil {
		return peer.Result{}, e
	}
	if p.Identity.Kind != r.MPC || p.Identity.MPC != x.Source || p.ID() != x.Package {
		return peer.Result{}, core.ErrScopeMismatch
	}
	return n.replace(c, q, box, p.Ciphertext)
}
