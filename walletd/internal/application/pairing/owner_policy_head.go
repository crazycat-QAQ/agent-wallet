package pairing

import (
	"context"
	"encoding/json"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/management"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/policy"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

func (n *TaskParticipant) OwnerPolicyHead(ctx context.Context, q m.Request) (map[string]any, error) {
	b, d := q.Body, n.s.d
	usage := b.Action == "wallet.usage" || b.Action == "wallet.usage-detail"
	if !usage && b.Action != "wallet.policy-head" && b.Action != "wallet.lease-receipt" {
		return nil, core.ErrScopeMismatch
	}
	h, e := d.ManagementCodec.HashManagement(b)
	if e != nil {
		return nil, e
	}
	pr, e := n.managementOwner(ctx, b, q.Proof, string(b.Operation), h, b.Action, true)
	if e != nil {
		return nil, e
	}
	out := map[string]any{"query_id": b.Operation, "instance_id": b.Instance, "wallet_id": b.Wallet, "environment": b.Environment, "role": d.Role}
	e = d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		owner, e := d.Authenticate.CurrentOwner(c, tx, pr)
		if e != nil {
			return e
		}
		if b.Action == "wallet.lease-receipt" {
			ref := b.Ref()
			ref.OperationID = b.Creation
			until, e := tx.Management().UnlockExpiry(c, ref)
			if e != nil {
				return e
			}
			out["operation_id"] = b.Creation
			out["expires_at"] = until
			return nil
		}
		w, e := tx.Wallets().Get(c, b.WalletRef())
		if e != nil {
			return e
		}
		var signed policy.SignedManifest
		if w.Mode == core.WalletLocalHD {
			if d.Role != core.RoleLocal {
				return core.ErrScopeMismatch
			}
			r, e := tx.Policies().GetCurrent(c, b.WalletRef())
			if e != nil {
				return e
			}
			signed = r.Signed
		} else {
			r, e := tx.Peering().Get(c, d.Instance, peering.PolicyRecord, string(b.Wallet))
			if e != nil {
				return e
			}
			var state policyState
			if (r.Body.State != "ACTIVE" && !(d.Role == core.RoleLocal && r.Body.State == "HISTORICAL")) ||
				json.Unmarshal(r.Body.Payload, &state) != nil || state.Authority != d.Role {
				return core.ErrScopeMismatch
			}
			signed, e = d.Policies.DecodeSignedManifest(state.Manifest)
			if e != nil {
				return e
			}
		}
		f := signed.Manifest.Fields()
		signer := owner
		if f.OwnerCredentialVersion < owner.Ref.CredentialVersion {
			signer, e = tx.Identity().GetOwner(c, identity.OwnerCredentialRef{InstanceID: d.Instance, CredentialVersion: f.OwnerCredentialVersion})
			if e != nil {
				return e
			}
		}
		if f.OwnerCredentialVersion != signer.Ref.CredentialVersion || f.OwnerKeyID != signer.Key.KeyID ||
			f.Scope.Environment != b.Environment || f.Scope.Wallet.WalletID != b.Wallet {
			return core.ErrScopeMismatch
		}
		if e = d.PolicySignatures.VerifyPolicyManifest(c, signer.Key.PublicKey, signed); e != nil {
			return e
		}
		if usage {
			if w.Mode == core.WalletMPC2of2 && d.Role != core.RolePolicy {
				return core.ErrScopeMismatch
			}
			return n.ownerUsage(c, tx, b, f, out)
		}
		raw, e := d.Policies.EncodeSignedManifest(signed)
		if e != nil {
			return e
		}
		out["signed_manifest"] = raw
		out["signer_public_key"] = signer.Key.PublicKey[:]
		return nil
	})
	return out, e
}
