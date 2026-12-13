package pairing

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/management"
	p "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

// recoveryProgress authenticates the current controller without reserving a command
// sequence. Only records tied to this exact recovery can be returned.
func (n *TaskParticipant) recoveryProgress(ctx context.Context, q m.Request) (map[string]any, error) {
	d, b := n.s.d, q.Body
	h, err := d.ManagementCodec.HashManagement(b)
	if err != nil {
		return nil, err
	}
	pr, err := n.managementOwner(ctx, b, q.Proof, string(b.Operation), h, b.Action, true)
	if err != nil {
		return nil, err
	}
	out := map[string]any{"query_id": b.Operation, "instance_id": b.Instance, "environment": b.Environment, "wallet_id": b.Wallet, "role": d.Role}
	err = d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c, ref := tx.Context(), b.WalletRef()
		if _, e := d.Authenticate.CurrentOwner(c, tx, pr); e != nil {
			return e
		}
		if d.Role == core.RolePolicy {
			if e := tx.AuthorityStateRecoveryGuard().CheckSigning(c, d.Role); e != nil {
				return e
			}
			snap, e := verifiedQuota(c, tx, quota.Scope{Wallet: ref, Environment: b.Environment})
			if e != nil {
				return e
			}
			out["ledger_version"] = wrapperVersion(snap.Head.Version)
		}
		if b.Creation == "" {
			if d.Role != core.RolePolicy {
				return core.ErrScopeMismatch
			}
			w, e := tx.Wallets().Get(c, ref)
			if e != nil {
				return e
			}
			if w.Mode != core.WalletMPC2of2 || w.State != core.WalletActive {
				return core.ErrInvalidTransition
			}
			locked, e := tx.Refresh().Locked(c, ref)
			if e != nil {
				return e
			}
			if locked {
				return core.ErrWalletCreationUncertain
			}
			row, e := tx.Peering().Get(c, b.Instance, p.WalletBinding, string(b.Wallet))
			if e != nil {
				return e
			}
			var st walletState
			if row.Body.State != "ACTIVE" || json.Unmarshal(row.Body.Payload, &st) != nil {
				return core.ErrInvalidTransition
			}
			digest, e := d.Codec.HashWalletBinding(st.Binding)
			if e != nil {
				return e
			}
			_, mat, e := tx.MPCConfigs().ActiveSource(c, ref)
			if e != nil {
				return e
			}
			out["state"], out["config"], out["binding_hash"], out["binding"], out["pair_id"] = "ACTIVE", hexDigest(mat.Config), hexDigest(digest), st.Binding, row.Body.PairingID
			out["root"], out["chain"] = mat.Public.Root, mat.Public.Chain
			return nil
		}
		if d.Role == core.RolePolicy {
			old, e := tx.DeviceRecovery().Get(c, ref)
			if e != nil {
				return e
			}
			if old.Freeze.ID != b.Creation {
				return core.ErrScopeMismatch
			}
			fh, e := d.Identity.HashRecoveryCommand(old.Proof.Message)
			if e != nil {
				return e
			}
			out["freeze_proof_hash"] = hexDigest(fh)
			out["freeze"], out["state"] = old.Freeze, "RECOVERY_LOCKED"
		}
		x, e := tx.DeviceRecovery().Replacement(c, ref)
		if e == nil {
			if x.Intent.Freeze.ID != b.Creation {
				return core.ErrScopeMismatch
			}
			out["freeze"], out["session_id"], out["state"] = x.Intent.Freeze, x.Session, "REPLACEMENT_STAGED"
			if x.Confirmed {
				out["state"] = "DEVICE_REPLACED_RECOVERY_LOCKED"
			}
		} else if d.Role != core.RolePolicy || !errors.Is(e, core.ErrNotFound) {
			return e
		}
		out["recovery_id"] = b.Creation
		done, e := tx.Peering().Get(c, b.Instance, p.RecoveryCompleted, string(b.Creation))
		if e == nil {
			var att completionEvidence
			if json.Unmarshal(done.Body.Payload, &att) != nil || att.Recovery != b.Creation || x.Intent.Freeze.Wallet != b.Wallet {
				return core.ErrScopeMismatch
			}
			out["state"] = "RECOVERY_COMPLETED"
			if b.VerificationID != "" && done.Proof.Message.Request.RequestID == string(b.VerificationID) {
				out["receipt"], e = encodeSignedPeerRecord(d.PeerCodec, d.Identity, done)
				if e != nil || d.Role != core.RolePolicy {
					return e
				}
				record, e := tx.Peering().GetVersion(c, b.Instance, p.PolicyRecord, string(b.Wallet), att.Version)
				if e != nil {
					return e
				}
				if record.Body.SourceHash != done.Body.SourceHash || record.Body.PairingID != done.Body.PairingID || record.Proof.Message.Request.RequestID != done.Proof.Message.Request.RequestID {
					return core.ErrStorageFailure
				}
				out["policy_evidence"], e = encodeSignedPeerRecord(d.PeerCodec, d.Identity, record)
				return e
			}
		} else if e != nil && !errors.Is(e, core.ErrNotFound) {
			return e
		}
		if b.VerificationID != "" {
			ready, e := tx.Peering().Get(c, b.Instance, p.RecoveryReady, string(b.VerificationID))
			if e != nil {
				return e
			}
			var att completionEvidence
			if json.Unmarshal(ready.Body.Payload, &att) != nil || att.Recovery != b.Creation || ready.Proof.Message.Request.RequestID != string(b.VerificationID) {
				return core.ErrScopeMismatch
			}
			out["receipt"], e = encodeSignedPeerRecord(d.PeerCodec, d.Identity, ready)
			return e
		}
		return nil
	})
	return out, err
}
