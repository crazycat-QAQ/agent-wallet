package pairing

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	storemodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/storage"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

func (s *Sessions) ApplyWallet(ctx context.Context, lease secret.InstanceUnlockLease, q model.OwnerRequest) (out model.Result, err error) {
	if s == nil || ctx == nil || q.Body.Action != model.WalletApply {
		return out, core.ErrInvalidArgument
	}
	if e := s.enter(ctx); e != nil {
		return out, e
	}
	defer s.leave()
	p, e := s.peerOwner(ctx, q, identity.ActionPeerWalletApply)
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
	old, st, e := s.walletRecord(ctx, b.WalletID)
	if e != nil {
		return out, e
	}
	if st.Binding != b {
		return out, core.ErrVersionConflict
	}
	if old.Body.State != "PROPOSED" {
		if old.Body.SourceHash == p.ProofHash() {
			return s.ownerResult(ctx, p, q, func(context.Context, storage.TxPorts) error { return core.ErrIdempotencyConflict }, out)
		}
		return out, core.ErrInvalidTransition
	}
	head, e := s.recordHead(ctx, model.WalletBinding, string(b.WalletID))
	if e != nil {
		return out, e
	}
	st.OwnerProof = q.Proof
	payload, e := json.Marshal(st)
	if e != nil {
		return out, e
	}
	r, e := s.signRecord(ctx, h, head, q.Body.PairingID, "PENDING", payload, p.ProofHash(), string(q.Body.OperationID))
	if e != nil {
		return out, e
	}
	hash, e := s.d.Codec.HashWalletBinding(b)
	if e != nil {
		return out, e
	}
	receipt, e := encodeSignedPeerRecord(s.d.PeerCodec, s.d.Identity, r)
	if e != nil {
		return out, e
	}
	out = model.Result{State: "WALLET_BINDING_PENDING", Hash: "0x" + hex.EncodeToString(hash[:]), Version: b.Version, Receipt: receipt}
	return s.ownerResult(ctx, p, q, func(c context.Context, tx storage.TxPorts) error {
		if e := s.current(c, tx, p, h.Identity()); e != nil {
			return e
		}
		pair, e := tx.Peering().Get(c, s.d.Instance, model.InstanceBinding, q.Body.PairingID)
		if e != nil || pair.Body.State != "ACTIVE" {
			return core.ErrAuthorizationDenied
		}
		rows, e := peerRecords(c, tx.Peering(), s.d.Instance, model.WalletBinding)
		if e != nil {
			return e
		}
		for _, other := range rows {
			var state walletState
			if json.Unmarshal(other.Body.Payload, &state) != nil {
				return core.ErrStorageFailure
			}
			if state.Binding.WalletID != b.WalletID && state.Binding.KeyRef == b.KeyRef {
				return core.ErrAlreadyExists
			}
		}
		if e = tx.Peering().Append(c, head, r); e != nil {
			return e
		}
		ref := core.WalletRef{InstanceID: s.d.Instance, WalletID: b.WalletID}
		w, e := tx.Wallets().Get(c, ref)
		now := s.d.Now().UTC()
		if errors.Is(e, core.ErrNotFound) {
			w = storemodel.WalletMetadata{Ref: ref, Mode: core.WalletMPC2of2, State: core.WalletCreatePending, RecordVersion: core.RecordVersion{Version: 1, CreatedAt: now, UpdatedAt: now}}
			if e = tx.Wallets().Create(c, w); e != nil {
				return e
			}
		} else if e != nil {
			return e
		}
		if w.Mode != core.WalletMPC2of2 {
			return core.ErrInvalidTransition
		}
		_, e = tx.Peering().LockWallet(c, ref, w.Version, now)
		return e
	}, out)
}
