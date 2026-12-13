package pairing

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	base "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

type walletState struct {
	AuthorityInstance core.InstanceID
	Binding           base.WalletPeerBinding
	OwnerProof        identity.SignedOwnerCommand
	RemoteReceipt     []byte
	Renewal           *bindingRenewal `json:",omitempty"`
}

func (s *Sessions) walletRecord(ctx context.Context, id core.WalletID) (model.SignedRecord, walletState, error) {
	r, e := s.record(ctx, model.WalletBinding, string(id))
	if e != nil {
		return r, walletState{}, e
	}
	var st walletState
	if json.Unmarshal(r.Body.Payload, &st) != nil || st.Binding.Validate() != nil || st.Binding.WalletID != id {
		return model.SignedRecord{}, walletState{}, core.ErrStorageFailure
	}
	return r, st, nil
}
func (s *Sessions) validateWalletDeclaration(ctx context.Context, h identity.DeviceKeyHandle, b base.WalletPeerBinding, pid string) error {
	if b.Validate() != nil || b.Environment != s.d.Environment {
		return core.ErrInvalidArgument
	}
	if e := s.checkDevices(b.Devices, h.Identity()); e != nil {
		return e
	}
	r, state, e := s.instanceRecord(ctx, pid)
	if e != nil {
		return e
	}
	if r.Body.State != "ACTIVE" || state.Binding.Devices != b.Devices {
		return core.ErrAuthorizationDenied
	}
	hash, e := s.d.Codec.HashInstanceBinding(state.Binding)
	if e != nil || hash != b.InstanceBindingHash {
		return core.ErrScopeMismatch
	}
	now := identity.MessageTime(s.d.Now().UnixMilli())
	if now < b.IssuedAt || now >= b.ExpiresAt {
		return core.ErrAuthenticationExpired
	}
	return nil
}
func (s *Sessions) PrepareWallet(ctx context.Context, lease secret.InstanceUnlockLease, q model.OwnerRequest) (out model.Result, err error) {
	if s == nil || ctx == nil || q.Body.Action != model.WalletPrepare {
		return out, core.ErrInvalidArgument
	}
	if e := s.enter(ctx); e != nil {
		return out, e
	}
	defer s.leave()
	p, e := s.peerOwner(ctx, q, identity.ActionPeerWalletPrepare)
	if e != nil {
		return out, e
	}
	h, e := s.device(ctx, lease)
	if e != nil {
		return out, e
	}
	defer h.Destroy()
	b, e := s.d.Codec.DecodeWalletBinding(q.Body.Payload)
	if e != nil {
		return out, e
	}
	if b.WalletID != q.Body.WalletID || b.Version != q.Body.Version {
		return out, core.ErrScopeMismatch
	}
	if e = s.validateWalletDeclaration(ctx, h, b, q.Body.PairingID); e != nil {
		return out, e
	}
	head, e := s.recordHead(ctx, model.WalletBinding, string(b.WalletID))
	if e != nil {
		return out, e
	}
	origin := b.Devices.Local.Instance
	if head.Version != 0 {
		old, st, e := s.walletRecord(ctx, b.WalletID)
		if e != nil {
			return out, e
		}
		origin = st.AuthorityInstance
		if origin == "" {
			origin = st.Binding.Devices.Local.Instance
		}
		if st.Binding == b {
			if old.Body.SourceHash != p.ProofHash() {
				return out, core.ErrAlreadyExists
			}
			return s.ownerResult(ctx, p, q, func(context.Context, storage.TxPorts) error { return core.ErrIdempotencyConflict }, out)
		}
		if old.Body.State != "ACTIVE" && old.Body.State != "REVOKED" && old.Body.State != "CONFLICT" {
			return out, core.ErrInvalidTransition
		}
		previous, e := s.d.Codec.HashWalletBinding(st.Binding)
		if e != nil {
			return out, e
		}
		nextHash, e := s.d.Codec.HashWalletBinding(b)
		if e != nil {
			return out, e
		}
		_, e = base.CheckWalletVersion(base.WalletHead{Environment: st.Binding.Environment, WalletID: st.Binding.WalletID, KeyRef: st.Binding.KeyRef, Version: st.Binding.Version, Hash: previous}, b, nextHash)
		if e != nil {
			return out, e
		}
	}
	if head.Version == 0 && b.Version != 1 {
		return out, core.ErrVersionConflict
	}
	payload, e := json.Marshal(walletState{Binding: b, OwnerProof: q.Proof, AuthorityInstance: origin})
	if e != nil {
		return out, e
	}
	r, e := s.signRecord(ctx, h, head, q.Body.PairingID, "PROPOSED", payload, p.ProofHash(), string(q.Body.OperationID))
	if e != nil {
		return out, e
	}
	hash, e := s.d.Codec.HashWalletBinding(b)
	if e != nil {
		return out, e
	}
	wire, e := encodeSignedPeerRecord(s.d.PeerCodec, s.d.Identity, r)
	if e != nil {
		return out, e
	}
	out = model.Result{State: "WALLET_BINDING_PROPOSED", Hash: "0x" + hex.EncodeToString(hash[:]), Version: b.Version, Receipt: wire}
	return s.ownerResult(ctx, p, q, func(c context.Context, tx storage.TxPorts) error {
		if e := s.current(c, tx, p, h.Identity()); e != nil {
			return e
		}
		pair, e := tx.Peering().Get(c, s.d.Instance, model.InstanceBinding, q.Body.PairingID)
		if e != nil || pair.Body.State != "ACTIVE" {
			return core.ErrAuthorizationDenied
		}
		ref := core.WalletRef{InstanceID: s.d.Instance, WalletID: b.WalletID}
		wallet, e := tx.Wallets().Get(c, ref)
		exists := e == nil
		if e != nil && !errors.Is(e, core.ErrNotFound) {
			return e
		}
		if exists && (head.Version == 0 || wallet.Mode != core.WalletMPC2of2) {
			return core.ErrAlreadyExists
		}
		if e = tx.Peering().Append(c, head, r); e != nil {
			return e
		}
		if exists {
			_, e = tx.Peering().LockWallet(c, ref, wallet.Version, s.d.Now().UTC())
			return e
		}
		return nil
	}, out)
}
