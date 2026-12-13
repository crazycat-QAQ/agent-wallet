package pairing

import (
	"context"
	"crypto/sha256"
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

type revokedDevice struct{ Device base.Device }

func deviceRevocationID(d base.Device) string {
	h := sha256.Sum256([]byte(string(d.Instance) + "\x00" + d.DeviceID))
	return hex.EncodeToString(h[:])
}
func (s *Sessions) Revoke(ctx context.Context, lease secret.InstanceUnlockLease, q model.OwnerRequest) (out model.Result, err error) {
	if s == nil || ctx == nil {
		return out, core.ErrInvalidArgument
	}
	if e := s.enter(ctx); e != nil {
		return out, e
	}
	defer s.leave()
	action := identity.ActionPeerWalletRevoke
	if q.Body.Action == model.DeviceRevoke {
		action = identity.ActionPeerDeviceRevoke
	} else if q.Body.Action != model.WalletRevoke {
		return out, core.ErrInvalidArgument
	}
	p, e := s.peerOwner(ctx, q, action)
	if e != nil {
		return out, e
	}
	h, e := s.device(ctx, lease)
	if e != nil {
		return out, e
	}
	defer h.Destroy()
	var effects []recordEffect
	if q.Body.Action == model.WalletRevoke {
		r, st, e := s.walletRecord(ctx, q.Body.WalletID)
		if e != nil {
			return out, e
		}
		if st.Binding.Version != q.Body.Version || r.Body.PairingID != q.Body.PairingID {
			return out, core.ErrVersionConflict
		}
		if r.Body.State == "REVOKED" {
			if r.Body.SourceHash == p.ProofHash() {
				return s.ownerResult(ctx, p, q, func(context.Context, storage.TxPorts) error { return core.ErrIdempotencyConflict }, out)
			}
			return out, core.ErrAlreadyExists
		}
		effect, e := s.prepareWalletRecord(ctx, h, st, q.Body.PairingID, "REVOKED", nil, p.ProofHash(), string(q.Body.OperationID))
		if e != nil {
			return out, e
		}
		effects = append(effects, effect)
	} else {
		r, st, e := s.instanceRecord(ctx, q.Body.PairingID)
		if e != nil {
			return out, e
		}
		remote := st.Binding.Devices.Policy
		if s.d.Role == core.RolePolicy {
			remote = st.Binding.Devices.Local
		}
		if uint64(remote.CredentialVersion) != uint64(q.Body.Version) {
			return out, core.ErrVersionConflict
		}
		if r.Body.State == "REVOKED" {
			if r.Body.SourceHash == p.ProofHash() {
				return s.ownerResult(ctx, p, q, func(context.Context, storage.TxPorts) error { return core.ErrIdempotencyConflict }, out)
			}
			return out, core.ErrAlreadyExists
		}
		head, e := s.recordHead(ctx, model.DeviceRevocation, deviceRevocationID(remote))
		if e != nil {
			return out, e
		}
		payload, _ := json.Marshal(revokedDevice{remote})
		tombstone, e := s.signRecord(ctx, h, head, q.Body.PairingID, "REVOKED", payload, p.ProofHash(), string(q.Body.OperationID))
		if e != nil {
			return out, e
		}
		effects = append(effects, recordEffect{head, tombstone})
		var rows []model.SignedRecord
		e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
			var e error
			rows, e = peerRecords(tx.Context(), tx.Peering(), s.d.Instance, model.InstanceBinding)
			return e
		})
		if e != nil {
			return out, e
		}
		selected := map[string]bool{}
		for _, row := range rows {
			var state instanceState
			if json.Unmarshal(row.Body.Payload, &state) != nil {
				return out, core.ErrStorageFailure
			}
			d := state.Binding.Devices.Policy
			if s.d.Role == core.RolePolicy {
				d = state.Binding.Devices.Local
			}
			if d.Instance != remote.Instance || d.DeviceID != remote.DeviceID || d.CredentialVersion > remote.CredentialVersion || row.Body.State == "REVOKED" {
				continue
			}
			selected[row.Body.PairingID] = true
			head, e := s.recordHead(ctx, model.InstanceBinding, row.Body.ID)
			if e != nil {
				return out, e
			}
			record, e := s.signRecord(ctx, h, head, row.Body.PairingID, "REVOKED", row.Body.Payload, p.ProofHash(), string(q.Body.OperationID))
			if e != nil {
				return out, e
			}
			effects = append(effects, recordEffect{head, record})
		}
		e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
			var e error
			rows, e = peerRecords(tx.Context(), tx.Peering(), s.d.Instance, model.WalletBinding)
			return e
		})
		if e != nil {
			return out, e
		}
		for _, row := range rows {
			if !selected[row.Body.PairingID] || row.Body.State == "REVOKED" {
				continue
			}
			head, e := s.recordHead(ctx, model.WalletBinding, row.Body.ID)
			if e != nil {
				return out, e
			}
			record, e := s.signRecord(ctx, h, head, row.Body.PairingID, "REVOKED", row.Body.Payload, p.ProofHash(), string(q.Body.OperationID))
			if e != nil {
				return out, e
			}
			effects = append(effects, recordEffect{head, record})
		}
	}
	out = model.Result{State: "REVOKED", Version: q.Body.Version}
	return s.ownerResult(ctx, p, q, func(c context.Context, tx storage.TxPorts) error {
		if e := s.current(c, tx, p, h.Identity()); e != nil {
			return e
		}
		if e := s.applyEffects(c, tx, effects); e != nil {
			return e
		}
		for _, effect := range effects {
			if effect.Record.Body.Kind != model.WalletBinding {
				continue
			}
			ref := core.WalletRef{InstanceID: s.d.Instance, WalletID: core.WalletID(effect.Record.Body.ID)}
			w, e := tx.Wallets().Get(c, ref)
			if errors.Is(e, core.ErrNotFound) {
				continue
			}
			if e != nil {
				return e
			}
			if _, e = tx.Peering().LockWallet(c, ref, w.Version, s.d.Now().UTC()); e != nil {
				return e
			}
		}
		return nil
	}, out)
}
