package pairing

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	base "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	peer "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

type bindingRenewal struct {
	Operation                            core.OperationID
	Config, SourceBinding, PolicyBinding identity.MessageDigest
}

func (s *Sessions) renewBinding(ctx context.Context, lease secret.InstanceUnlockLease, q peer.OwnerRequest) (out peer.Result, err error) {
	ctx = storage.PeerAdmission(ctx)
	cmd := q.Body
	principal, e := s.peerOwner(ctx, q, identity.APIAction("instance.peer."+string(cmd.Action)))
	if e != nil {
		return out, e
	}
	dev, e := s.device(ctx, lease)
	if e != nil {
		return out, e
	}
	defer dev.Destroy()
	ref := core.WalletRef{InstanceID: s.d.Instance, WalletID: cmd.WalletID}
	var head peer.Head
	var authority base.Authorization
	var payload []byte
	var state string
	var stored bool
	var digest identity.MessageDigest
	inspect := func(c context.Context, tx storage.TxPorts, lookup bool) error {
		if e := s.current(c, tx, principal, dev.Identity()); e != nil {
			return e
		}
		if lookup && cmd.Action != peer.BindingRenewInspect {
			_, e := tx.Operations().Get(c, core.OperationRef{Scope: core.OperationScope{InstanceID: s.d.Instance}, OperationID: cmd.OperationID})
			if e == nil {
				stored = true
				return nil
			}
			if !errors.Is(e, core.ErrNotFound) {
				return e
			}
		}
		pair, e := s.approval(c, tx, cmd.PairingID, dev.Identity())
		if e != nil {
			return e
		}
		ir, e := tx.Peering().Get(c, s.d.Instance, peer.InstanceBinding, cmd.PairingID)
		if e != nil {
			return e
		}
		var inst instanceState
		if ir.Body.State != "ACTIVE" || json.Unmarshal(ir.Body.Payload, &inst) != nil || inst.Binding.Devices != pair.Devices {
			return core.ErrAuthorizationDenied
		}
		r, e := tx.Peering().Get(c, s.d.Instance, peer.WalletBinding, string(cmd.WalletID))
		if e != nil {
			return e
		}
		var st walletState
		if r.Body.PairingID != cmd.PairingID || json.Unmarshal(r.Body.Payload, &st) != nil || st.Binding.Validate() != nil || st.Binding.Devices != pair.Devices {
			return core.ErrScopeMismatch
		}
		ih, e := s.d.Codec.HashInstanceBinding(inst.Binding)
		if e != nil || ih != st.Binding.InstanceBindingHash {
			return core.ErrScopeMismatch
		}
		w, e := tx.Wallets().Get(c, ref)
		if e != nil {
			return e
		}
		if w.Mode != core.WalletMPC2of2 || w.State != core.WalletActive {
			return core.ErrInvalidTransition
		}
		if e = tx.MPCConfigs().CheckBindingRenewal(c, ref); e != nil {
			return e
		}
		src, mat, e := tx.MPCConfigs().ActiveSource(c, ref)
		if e != nil {
			return e
		}
		state = "ACTIVE"
		if cmd.Action != peer.BindingRenewCommit {
			if r.Body.State != "ACTIVE" {
				return core.ErrInvalidTransition
			}
			next, e := s.d.Codec.DecodeWalletBinding(cmd.Payload[32:])
			if e != nil {
				return e
			}
			previous, e := s.d.Codec.HashWalletBinding(st.Binding)
			if e != nil {
				return e
			}
			expected := st.Binding
			expected.Version++
			expected.PreviousHash = previous
			expected.ExpiresAt = next.ExpiresAt
			if next != expected || next.Version != cmd.Version || next.ExpiresAt <= st.Binding.ExpiresAt || (cmd.Action == peer.BindingRenewInspect && identity.MessageTime(s.d.Now().UnixMilli()) >= next.ExpiresAt) || identity.MessageDigest(cmd.Payload[:32]) != mat.Config {
				return core.ErrScopeMismatch
			}
			// Only the current config's original descriptor can be carried across renewals.
			if src.Descriptor.Scope.WalletBindingHash != previous && (st.Renewal == nil || st.Renewal.Config != mat.Config || st.Renewal.SourceBinding != src.Descriptor.Scope.WalletBindingHash) {
				return core.ErrScopeMismatch
			}
			link := bindingRenewal{Operation: cmd.OperationID, Config: mat.Config, SourceBinding: src.Descriptor.Scope.WalletBindingHash}
			pr, e := tx.Peering().Get(c, s.d.Instance, peer.PolicyRecord, string(cmd.WalletID))
			if e == nil {
				var policy policyState
				if pr.Body.State != "ACTIVE" || json.Unmarshal(pr.Body.Payload, &policy) != nil || policy.BindingHash != previous && (st.Renewal == nil || policy.BindingHash != st.Renewal.PolicyBinding) {
					return core.ErrScopeMismatch
				}
				link.PolicyBinding = policy.BindingHash
			} else if !errors.Is(e, core.ErrNotFound) {
				return e
			}
			st.Binding = next
			st.Renewal = &link
			st.RemoteReceipt = nil
			state = "RENEWING"
		} else {
			if r.Body.State != "RENEWING" || st.Renewal == nil || cmd.Version != st.Binding.Version || mat.Config != st.Renewal.Config {
				return core.ErrInvalidTransition
			}
			remote, e := s.verifyRemoteRecord(c, pair, cmd.Payload, peer.WalletBinding, string(ref.WalletID))
			if e != nil {
				return e
			}
			var other walletState
			if remote.Body.State != "RENEWING" || json.Unmarshal(remote.Body.Payload, &other) != nil || other.Renewal == nil || other.Binding != st.Binding || other.Renewal.Config != mat.Config || other.Renewal.Operation != st.Renewal.Operation || other.Renewal.SourceBinding != st.Renewal.SourceBinding {
				return core.ErrScopeMismatch
			}
			st.RemoteReceipt = cmd.Payload
		}
		st.OwnerProof = q.Proof
		payload, e = json.Marshal(st)
		if e != nil {
			return e
		}
		prev, e := s.d.PeerCodec.HashPeerRecord(r.Body)
		if e != nil {
			return e
		}
		head = peer.Head{Instance: s.d.Instance, Kind: peer.WalletBinding, ID: string(ref.WalletID), Version: r.Body.Version, Hash: prev}
		authority = pair
		digest, e = s.d.Codec.HashWalletBinding(st.Binding)
		return e
	}
	e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error { return inspect(tx.Context(), tx, true) })
	if e != nil {
		return out, e
	}
	if cmd.Action == peer.BindingRenewInspect {
		return peer.Result{State: "RENEWABLE", Version: cmd.Version, Hash: hex.EncodeToString(digest[:])}, nil
	}
	if stored {
		return s.ownerResult(ctx, principal, q, func(context.Context, storage.TxPorts) error { return core.ErrIdempotencyConflict }, out)
	}
	rec, e := s.signRecordFor(ctx, dev, head, authority, state, payload, principal.ProofHash(), string(cmd.OperationID))
	if e != nil {
		return out, e
	}
	raw, e := encodeSignedPeerRecord(s.d.PeerCodec, s.d.Identity, rec)
	if e != nil {
		return out, e
	}
	out = peer.Result{State: state, Version: cmd.Version, Hash: hex.EncodeToString(digest[:]), Receipt: raw}
	expected := head
	return s.ownerResult(ctx, principal, q, func(c context.Context, tx storage.TxPorts) error {
		if e := inspect(c, tx, false); e != nil {
			return e
		}
		if stored || head != expected || state != rec.Body.State || !bytes.Equal(payload, rec.Body.Payload) {
			return core.ErrVersionConflict
		}
		return tx.Peering().Append(c, head, rec)
	}, out)
}

// Derive the authorization scope for new work without rewriting the archived config descriptor.
func (s *Sessions) currentSource(c context.Context, tx storage.TxPorts, ref core.WalletRef) (m.Record, wallet.CreationMaterial, error) {
	r, mat, e := tx.MPCConfigs().ActiveSource(c, ref)
	if e != nil {
		return r, mat, e
	}
	b, e := tx.Peering().Get(c, s.d.Instance, peer.WalletBinding, string(ref.WalletID))
	if e != nil {
		return r, mat, e
	}
	var st walletState
	if json.Unmarshal(b.Body.Payload, &st) != nil {
		return r, mat, core.ErrStorageFailure
	}
	if st.Renewal == nil {
		return r, mat, nil
	}
	if b.Body.State != "ACTIVE" || len(st.RemoteReceipt) == 0 {
		return r, mat, core.ErrAuthorizationDenied
	}
	bh, e := s.d.Codec.HashWalletBinding(st.Binding)
	if e != nil {
		return r, mat, e
	}
	if r.Descriptor.Scope.WalletBindingHash != bh {
		if st.Renewal.Config != mat.Config || st.Renewal.SourceBinding != r.Descriptor.Scope.WalletBindingHash {
			return r, mat, core.ErrScopeMismatch
		}
		r.Descriptor.Scope.WalletBindingVersion = st.Binding.Version
		r.Descriptor.Scope.WalletBindingHash = bh
	}
	if e = r.Descriptor.ValidateForBinding(st.Binding, bh); e != nil {
		return r, mat, e
	}
	return r, mat, nil
}
