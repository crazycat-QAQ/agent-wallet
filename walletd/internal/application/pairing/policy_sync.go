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
	policy "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/policy"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

type policyState struct {
	Manifest    []byte
	Possession  []byte
	BindingHash identity.MessageDigest
	Authority   core.NodeRole
	// VerifiedAt is the original live enrollment check on Policy, preserved by
	// Local. The Device-authenticated delivery lets a delayed copy verify that
	// historical possession without extending a request's replay lifetime.
	VerifiedAt identity.MessageTime
}
type policyPreparation struct {
	signed      policy.SignedManifest
	transition  policy.Transition
	hash        policy.ManifestHash
	head        model.Head
	bindingHash identity.MessageDigest
	verifiedAt  identity.MessageTime
	historical  bool
}

// Replacing Local changes the endpoint, but the existing policy history keeps
// the wallet's original authority. Older first-generation records omit it.
func (binding walletState) policyScope() policy.Scope {
	origin := binding.AuthorityInstance
	if origin == "" {
		origin = binding.Binding.Devices.Local.Instance
	}
	return policy.Scope{Environment: binding.Binding.Environment, Wallet: core.WalletRef{InstanceID: origin, WalletID: binding.Binding.WalletID}, KeyRef: binding.Binding.KeyRef}
}

// DraftPolicyScope authenticates an ordinary MPC handoff against the active
// binding in the caller's transaction, independently of the supplied manifest.
func (s *Sessions) DraftPolicyScope(ctx context.Context, tx storage.TxPorts, ref core.WalletRef) (policy.Scope, error) {
	if s == nil || s.d.Role != core.RoleLocal || ref.InstanceID != s.d.Instance {
		return policy.Scope{}, core.ErrAuthorizationDenied
	}
	r, e := tx.Peering().Get(ctx, s.d.Instance, model.WalletBinding, string(ref.WalletID))
	if e != nil {
		return policy.Scope{}, e
	}
	_, binding, e := s.activeWallet(ctx, tx, r.Body.PairingID, ref.WalletID)
	if e != nil {
		return policy.Scope{}, e
	}
	if binding.Binding.Devices.Local.Instance != s.d.Instance {
		return policy.Scope{}, core.ErrScopeMismatch
	}
	return binding.policyScope(), nil
}

func (s *Sessions) validatePolicy(ctx context.Context, tx storage.TxPorts, pid string, w core.WalletID, raw, proofRaw []byte, version core.StateVersion, verifiedAt identity.MessageTime, allowHistory bool) (out policyPreparation, err error) {
	if s.d.Policies == nil || s.d.PolicySignatures == nil {
		return out, core.ErrAuthorizationUnavailable
	}
	m, e := s.d.Policies.DecodeSignedManifest(raw)
	if e != nil {
		return out, e
	}
	f := m.Manifest.Fields()
	_, binding, e := s.activeWallet(ctx, tx, pid, w)
	if e != nil {
		return out, e
	}
	owner, e := tx.Identity().GetActiveOwner(ctx, s.d.Instance)
	if e != nil {
		return out, e
	}
	currentOwnerVersion := owner.Ref.CredentialVersion
	if allowHistory {
		if s.d.Role != core.RoleLocal || verifiedAt == 0 {
			return out, core.ErrAuthorizationDenied
		}
		if f.OwnerCredentialVersion < currentOwnerVersion {
			owner, e = tx.Identity().GetOwner(ctx, identity.OwnerCredentialRef{InstanceID: s.d.Instance, CredentialVersion: f.OwnerCredentialVersion})
			if e != nil {
				return out, e
			}
		}
	}
	if f.Scope != binding.policyScope() || f.PolicyVersion != version || f.OwnerKeyID != owner.Key.KeyID || f.OwnerCredentialVersion != owner.Ref.CredentialVersion {
		return out, core.ErrScopeMismatch
	}
	if e = s.d.PolicySignatures.VerifyPolicyManifest(ctx, owner.Key.PublicKey, m); e != nil {
		return out, e
	}
	now := identity.MessageTime(s.d.Now().UnixMilli())
	if now < f.NotBefore || !allowHistory && now >= f.ExpiresAt {
		return out, core.ErrAuthenticationExpired
	}
	if verifiedAt == 0 {
		verifiedAt = now
	}
	if verifiedAt > now || verifiedAt < f.NotBefore || verifiedAt >= f.ExpiresAt {
		return out, core.ErrAuthenticationExpired
	}
	if _, e = s.d.Signatures.ParsePublicKey(f.Agent.Key.PublicKey[:]); e != nil {
		return out, e
	}
	recordHead, head, history, e := s.policyHistory(ctx, tx, f.Scope, f.Agent)
	if e != nil {
		return out, e
	}
	hash, e := s.d.Policies.HashManifest(m.Manifest)
	if e != nil {
		return out, e
	}
	transition, e := policy.CheckVersion(head, m.Manifest, hash)
	if e != nil {
		return out, e
	}
	change, e := policy.PlanAgentBinding(history, f.Agent)
	if e != nil {
		return out, e
	}
	if transition == policy.Unchanged && change.Kind() != policy.BindingKeep {
		return out, core.ErrVersionConflict
	}
	if change.RequiresPossession() || len(proofRaw) > 0 {
		if len(proofRaw) == 0 {
			return out, core.ErrAuthenticationFailed
		}
		proof, e := s.d.Identity.DecodeSignedAgentRequest(proofRaw)
		if e != nil {
			return out, e
		}
		expected, e := policy.AgentBindingProofMessage(m.Manifest, hash, proof.Message.Replay.IssuedAt, proof.Message.Replay.Expiry)
		if e != nil || proof.Message != expected || verifiedAt < proof.Message.Replay.IssuedAt || verifiedAt >= proof.Message.Replay.Expiry {
			return out, core.ErrAuthenticationFailed
		}
		if e = s.d.Signatures.VerifyAgentRequest(ctx, f.Agent.Key.PublicKey, proof); e != nil {
			return out, e
		}
	}
	bh, e := s.d.Codec.HashWalletBinding(binding.Binding)
	if e != nil {
		return out, e
	}
	return policyPreparation{signed: m, transition: transition, hash: hash, head: recordHead, bindingHash: bh, verifiedAt: verifiedAt, historical: now >= f.ExpiresAt || owner.Ref.CredentialVersion != currentOwnerVersion}, nil
}
func (s *Sessions) InstallPolicy(ctx context.Context, lease secret.InstanceUnlockLease, q model.OwnerRequest) (model.Result, error) {
	if s == nil || ctx == nil {
		return model.Result{}, core.ErrInvalidArgument
	}
	if e := s.enter(ctx); e != nil {
		return model.Result{}, e
	}
	defer s.leave()
	p, e := s.peerOwner(ctx, q, identity.ActionPeerPolicyInstall)
	if e != nil {
		return model.Result{}, e
	}
	h, e := s.device(ctx, lease)
	if e != nil {
		return model.Result{}, e
	}
	defer h.Destroy()
	proof, e := s.verifyReservation(ctx, h, q.Body)
	if e != nil {
		return model.Result{}, e
	}
	return s.installPolicy(ctx, p, h, q, q.Body.Payload, proof, 0, false)
}
func (s *Sessions) installPolicy(ctx context.Context, p identity.PrincipalContext, h identity.DeviceKeyHandle, q model.OwnerRequest, raw, proof []byte, verifiedAt identity.MessageTime, allowHistory bool) (model.Result, error) {
	return s.installVerifiedPolicy(ctx, h, q.Body, raw, proof, verifiedAt, allowHistory, p.ProofHash(), func(effect policyEffect, out model.Result) (model.Result, error) {
		return s.ownerResult(ctx, p, q, func(c context.Context, tx storage.TxPorts) error {
			if e := s.current(c, tx, p, h.Identity()); e != nil {
				return e
			}
			if s.d.Role == core.RolePolicy && q.Body.Action == model.PolicyInstall {
				_, e := tx.Peering().Get(c, s.d.Instance, model.PolicyFenced, string(q.Body.OperationID))
				if e == nil {
					return core.ErrVersionConflict
				}
				if !errors.Is(e, core.ErrNotFound) {
					return e
				}
			}
			return effect(c, tx)
		}, out)
	})
}

type policyEffect func(context.Context, storage.TxPorts) error

func (s *Sessions) installVerifiedPolicy(ctx context.Context, h identity.DeviceKeyHandle, q model.Command, raw, proof []byte, verifiedAt identity.MessageTime, allowHistory bool, source identity.MessageDigest, finish func(policyEffect, model.Result) (model.Result, error)) (model.Result, error) {
	var prepared policyPreparation
	e := s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		var e error
		if e = s.deviceCurrent(tx.Context(), tx, h.Identity()); e != nil {
			return e
		}
		prepared, e = s.validatePolicy(tx.Context(), tx, q.PairingID, q.WalletID, raw, proof, q.Version, verifiedAt, allowHistory)
		return e
	})
	if e != nil {
		return model.Result{}, e
	}
	out := model.Result{State: "POLICY_INSTALLED", Hash: "0x" + hex.EncodeToString(prepared.hash[:]), Version: prepared.signed.Manifest.Fields().PolicyVersion, Payload: append([]byte(nil), raw...)}
	state := "ACTIVE"
	if prepared.historical {
		state = "HISTORICAL"
		out.State = "POLICY_HISTORY_INSTALLED"
	}
	var record model.SignedRecord
	if prepared.transition != policy.Unchanged {
		payload, e := json.Marshal(policyState{Manifest: append([]byte(nil), raw...), Possession: append([]byte(nil), proof...), BindingHash: prepared.bindingHash, Authority: s.d.Role, VerifiedAt: prepared.verifiedAt})
		if e != nil {
			return out, e
		}
		record, e = s.signRecord(ctx, h, prepared.head, q.PairingID, state, payload, source, string(q.OperationID))
		if e != nil {
			return out, e
		}
	}
	return finish(func(c context.Context, tx storage.TxPorts) error {
		if e := s.deviceCurrent(c, tx, h.Identity()); e != nil {
			return e
		}
		// Revalidate the exact policy head, current Owner/device/wallet binding and
		// original possession evidence inside the enclosing Owner replay UOW.
		fresh, e := s.validatePolicy(c, tx, q.PairingID, q.WalletID, raw, proof, q.Version, prepared.verifiedAt, allowHistory)
		if e != nil {
			return e
		}
		if fresh.head != prepared.head || fresh.hash != prepared.hash || fresh.bindingHash != prepared.bindingHash || fresh.transition != prepared.transition || fresh.historical != prepared.historical {
			return core.ErrVersionConflict
		}
		if e = tx.Identity().ClaimAgentWallet(c, core.WalletRef{InstanceID: s.d.Instance, WalletID: q.WalletID}, fresh.signed.Manifest.Fields().Agent.Key); e != nil {
			return e
		}
		if prepared.transition == policy.Unchanged {
			return nil
		}
		return tx.Peering().Append(c, prepared.head, record)
	}, out)
}
func (s *Sessions) SyncPolicy(ctx context.Context, lease secret.InstanceUnlockLease, q model.OwnerRequest) (out model.Result, err error) {
	if s == nil || ctx == nil || s.d.Role != core.RoleLocal {
		return out, core.ErrAuthorizationDenied
	}
	if e := s.enter(ctx); e != nil {
		return out, e
	}
	defer s.leave()
	p, e := s.peerOwner(ctx, q, identity.ActionPeerPolicySync)
	if e != nil {
		return out, e
	}
	h, e := s.device(ctx, lease)
	if e != nil {
		return out, e
	}
	defer h.Destroy()
	var a base.Authorization
	e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		var e error
		a, e = s.approval(tx.Context(), tx, q.Body.PairingID, h.Identity())
		return e
	})
	if e != nil {
		return out, e
	}
	response, _, e := s.call(ctx, h, a, q, model.PolicyDeliver, nil)
	if e != nil {
		return out, e
	}
	var st policyState
	if json.Unmarshal(response.Payload, &st) != nil || st.Authority != core.RolePolicy || st.VerifiedAt == 0 || response.State != "POLICY_DELIVERED" || response.Version != q.Body.Version {
		return out, core.ErrInvalidMessageEncoding
	}
	// The current binding is checked again during the final install transaction.
	_, binding, e := s.walletRecord(ctx, q.Body.WalletID)
	if e != nil {
		return out, e
	}
	bh, e := s.d.Codec.HashWalletBinding(binding.Binding)
	if e != nil || bh != st.BindingHash {
		return out, core.ErrScopeMismatch
	}
	return s.installPolicy(ctx, p, h, q, st.Manifest, st.Possession, st.VerifiedAt, true)
}
func (s *Sessions) policyDelivery(ctx context.Context, p peerPrincipal) (out model.Result, err error) {
	e := s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		_, binding, e := s.activeWallet(tx.Context(), tx, p.pair.PairingID, p.request.Body.WalletID)
		if e != nil {
			return e
		}
		r, e := tx.Peering().GetVersion(tx.Context(), s.d.Instance, model.PolicyRecord, string(p.request.Body.WalletID), p.request.Body.Version)
		if e != nil {
			return core.ErrAuthorizationDenied
		}
		var st policyState
		if json.Unmarshal(r.Body.Payload, &st) != nil || st.Authority != core.RolePolicy || st.VerifiedAt == 0 {
			return core.ErrStorageFailure
		}
		currentHash, e := s.d.Codec.HashWalletBinding(binding.Binding)
		if e != nil {
			return e
		}
		// Delivery is authorized by the current binding, including after an Owner
		// rebind. Preserve original Manifest/PoP/time; do not discard wallet policy
		// history because the Device generation changed.
		st.BindingHash = currentHash
		m, e := s.d.Policies.DecodeSignedManifest(st.Manifest)
		if e != nil {
			return e
		}
		hash, e := s.d.Policies.HashManifest(m.Manifest)
		if e != nil {
			return e
		}
		payload, e := json.Marshal(st)
		if e != nil {
			return e
		}
		out = model.Result{State: "POLICY_DELIVERED", Hash: "0x" + hex.EncodeToString(hash[:]), Version: m.Manifest.Fields().PolicyVersion, Payload: payload}
		return nil
	})
	return out, e
}
