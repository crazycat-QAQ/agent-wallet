package pairing

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"reflect"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	base "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	p "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/policy"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

type Completion struct {
	Recovery             core.OperationID
	Config               identity.MessageDigest
	Manifest, Possession []byte
	Recipient            base.RecipientRef
	Peer                 []byte `json:",omitempty"`
	PolicyEvidence       []byte `json:",omitempty"`
}
type completionEvidence struct {
	ReservationVersion                 uint8
	Recovery                           core.OperationID
	Config, Binding, Manifest, Package identity.MessageDigest
	Version                            core.StateVersion
	Recipient                          base.RecipientRef
}

func (n *TaskParticipant) completionMaterial(c context.Context, tx storage.TxPorts, ref core.WalletRef, v Completion, historical identity.MessageTime) (storage.Replacement, storage.RefreshOperation, completionEvidence, error) {
	x, op, cfg, e := n.recoveryGeneration(c, tx, ref)
	var evidence completionEvidence
	if e != nil {
		return x, op, evidence, e
	}
	if x.Intent.Freeze.ID != v.Recovery || v.Config != cfg || v.Recipient.KeyID == (identity.MessageDigest{}) || v.Recipient.Version == 0 {
		return x, op, evidence, core.ErrScopeMismatch
	}
	rec, mat, e := tx.MPCConfigs().ActiveSource(c, ref)
	if e != nil {
		return x, op, evidence, e
	}
	h, e := n.s.d.Codec.HashWalletBinding(x.Intent.Binding)
	if e != nil {
		return x, op, evidence, e
	}
	idx := 0
	if n.s.d.Role == core.RolePolicy {
		idx = 1
	}
	ready := op.Statements[idx]
	if ready.Package != mat.Backup || ready.Root != mat.Public.Root || ready.Chain != mat.Public.Chain {
		return x, op, evidence, core.ErrRecoveryPackageInvalid
	}
	for i, st := range op.Statements {
		key := rec.Descriptor.Local.Device.Key
		if i%2 == 1 {
			key = rec.Descriptor.Policy.Device.Key
		}
		msg, e := st.Message(rec)
		if e != nil || st.Step != i+1 || st.Config != cfg || st.Proof.Message != msg || n.s.d.Signatures.VerifyPeerEnvelope(c, key.PublicKey, st.Proof) != nil {
			return x, op, evidence, core.ErrAuthenticationFailed
		}
	}
	latest, e := tx.Recovery().LatestVerification(c, ref, hex.EncodeToString(mat.Backup[:]))
	if e == nil && (latest.State != "VERIFIED" || latest.Identity.MPC.Config != cfg) {
		return x, op, evidence, core.ErrRecoveryPackageInvalid
	}
	if e != nil && !errors.Is(e, core.ErrNotFound) {
		return x, op, evidence, e
	}
	signed, e := n.s.d.Policies.DecodeSignedManifest(v.Manifest)
	if e != nil {
		return x, op, evidence, e
	}
	fields := signed.Manifest.Fields()
	hash, e := n.s.d.Policies.HashManifest(signed.Manifest)
	if e != nil {
		return x, op, evidence, e
	}
	owner, e := tx.Identity().GetActiveOwner(c, ref.InstanceID)
	if e != nil {
		return x, op, evidence, e
	}
	now := identity.MessageTime(n.s.d.Now().UnixMilli())
	if historical != 0 && now >= fields.ExpiresAt {
		now = historical
	}
	if fields.OwnerKeyID != owner.Key.KeyID || fields.OwnerCredentialVersion != owner.Ref.CredentialVersion || fields.Scope.Wallet != (core.WalletRef{InstanceID: x.Intent.Source.LocalInstance, WalletID: ref.WalletID}) || fields.Scope.KeyRef != x.Intent.Binding.KeyRef || fields.Scope.Environment != n.s.d.Environment || fields.Agent.Status != identity.CredentialActive || now < fields.NotBefore || now >= fields.ExpiresAt {
		return x, op, evidence, core.ErrScopeMismatch
	}
	if e = n.s.d.PolicySignatures.VerifyPolicyManifest(c, owner.Key.PublicKey, signed); e != nil {
		return x, op, evidence, e
	}
	pop, e := n.s.d.Identity.DecodeSignedAgentRequest(v.Possession)
	if e != nil {
		return x, op, evidence, e
	}
	expected, e := policy.AgentBindingProofMessage(signed.Manifest, hash, pop.Message.Replay.IssuedAt, pop.Message.Replay.Expiry)
	if e != nil || expected != pop.Message || now < expected.Replay.IssuedAt || now >= expected.Replay.Expiry {
		return x, op, evidence, core.ErrAuthenticationFailed
	}
	if e = n.s.d.Signatures.VerifyAgentRequest(c, fields.Agent.Key.PublicKey, pop); e != nil {
		return x, op, evidence, e
	}
	if idx == 1 {
		snap, e := verifiedQuota(c, tx, quota.Scope{Wallet: ref, Environment: n.s.d.Environment})
		if e != nil {
			return x, op, evidence, e
		}
		for _, row := range snap.Entries {
			if row.State != quota.Settled && row.State != quota.Released {
				return x, op, evidence, core.ErrInvalidTransition
			}
		}
		_, head, hist, e := n.s.policyHistory(c, tx, fields.Scope, fields.Agent)
		if e != nil {
			return x, op, evidence, e
		}
		if _, e = policy.CheckVersion(head, signed.Manifest, hash); e != nil {
			return x, op, evidence, e
		}
		change, e := policy.PlanAgentBinding(hist, fields.Agent)
		if e != nil || !change.RequiresPossession() {
			return x, op, evidence, core.ErrAuthorizationDenied
		}
		if head.Version > 0 {
			old, e := tx.Peering().Get(c, ref.InstanceID, p.PolicyRecord, string(ref.WalletID))
			if e != nil {
				return x, op, evidence, e
			}
			var ps policyState
			if json.Unmarshal(old.Body.Payload, &ps) != nil {
				return x, op, evidence, core.ErrStorageFailure
			}
			prev, e := n.s.d.Policies.DecodeSignedManifest(ps.Manifest)
			if e != nil {
				return x, op, evidence, e
			}
			prior := prev.Manifest.Fields()
			if prior.Agent.Key == fields.Agent.Key || !reflect.DeepEqual(prior.Rules, fields.Rules) {
				return x, op, evidence, core.ErrAuthorizationDenied
			}
		}
	}
	return x, op, completionEvidence{1, v.Recovery, cfg, h, identity.MessageDigest(hash), ready.Package, fields.PolicyVersion, v.Recipient}, nil
}

// A delayed Local mirror may use the original verification time only when both
// Policy device signatures attest this exact enrollment in the same transaction.
func (s *Sessions) completionTime(ctx context.Context, pair base.Authorization, wallet core.WalletID, v Completion) (identity.MessageTime, error) {
	if len(v.PolicyEvidence) == 0 {
		return 0, nil
	}
	if s.d.Role != core.RoleLocal {
		return 0, core.ErrScopeMismatch
	}
	done, err := s.verifyRemoteRecord(ctx, pair, v.Peer, p.RecoveryCompleted, string(v.Recovery))
	if err != nil {
		return 0, err
	}
	policyRec, err := s.verifyRemoteRecord(ctx, pair, v.PolicyEvidence, p.PolicyRecord, string(wallet))
	if err != nil {
		return 0, err
	}
	var att completionEvidence
	var state policyState
	if json.Unmarshal(done.Body.Payload, &att) != nil || json.Unmarshal(policyRec.Body.Payload, &state) != nil ||
		done.Body.State != "RECOVERY_COMPLETED" || policyRec.Body.State != "ACTIVE" || policyRec.Body.SourceHash != done.Body.SourceHash ||
		policyRec.Proof.Message.Request.RequestID != done.Proof.Message.Request.RequestID || att.Version != policyRec.Body.Version ||
		att.Recovery != v.Recovery || att.Config != v.Config || att.Recipient != v.Recipient || state.BindingHash != att.Binding ||
		state.Authority != core.RolePolicy || state.VerifiedAt != done.Body.UpdatedAt || state.VerifiedAt <= 0 ||
		int64(state.VerifiedAt) > s.d.Now().UnixMilli() || !bytes.Equal(state.Manifest, v.Manifest) || !bytes.Equal(state.Possession, v.Possession) {
		return 0, core.ErrScopeMismatch
	}
	return state.VerifiedAt, nil
}
func (n *TaskParticipant) completeDevice(ctx context.Context, q p.OwnerRequest) (p.Result, error) {
	s := n.s
	b := q.Body
	ref := core.WalletRef{InstanceID: b.Instance, WalletID: b.WalletID}
	var v Completion
	if b.Validate() != nil || b.Instance != s.d.Instance || b.Environment != s.d.Environment || json.Unmarshal(b.Payload, &v) != nil || q.Proof.Message.Request.RequestID != string(b.OperationID) || q.Proof.Message.Request.IdempotencyKey != string(b.OperationID) {
		return p.Result{}, core.ErrScopeMismatch
	}
	hash, e := s.d.PeerCodec.HashPeerCommand(b)
	if e != nil {
		return p.Result{}, e
	}
	owner, e := s.ownerFor(ctx, q.Proof, identity.APIAction(b.Action), hash, identity.MessageResource{Kind: identity.ResourceWallet, InstanceID: b.Instance, WalletID: b.WalletID})
	if e != nil {
		return p.Result{}, e
	}
	ready := b.Action == p.CompletionReady
	local := s.d.Role == core.RoleLocal
	if ready && (!local || len(v.Peer) != 0) || !ready && len(v.Peer) == 0 {
		return p.Result{}, core.ErrScopeMismatch
	}
	recordID := string(v.Recovery)
	kind := p.RecoveryCompleted
	state := "RECOVERY_COMPLETED"
	if ready {
		recordID = string(b.OperationID)
		kind = p.RecoveryReady
		state = "RECOVERY_READY"
	}
	h, e := n.device(ctx)
	if e != nil {
		return p.Result{}, e
	}
	defer h.Destroy()
	// A lost receipt can be returned after the wallet is already Active.
	prior, e := s.record(ctx, kind, recordID)
	if e == nil {
		if prior.Body.SourceHash != hash || prior.Proof.Message.Request.RequestID != string(b.OperationID) {
			return p.Result{}, core.ErrIdempotencyConflict
		}
		wire, e := encodeSignedPeerRecord(s.d.PeerCodec, s.d.Identity, prior)
		return p.Result{State: state, Payload: wire}, e
	}
	if !errors.Is(e, core.ErrNotFound) {
		return p.Result{}, e
	}
	var x storage.Replacement
	var op storage.RefreshOperation
	var ev completionEvidence
	var pair base.Authorization
	var historical identity.MessageTime
	e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		var e error
		pair, e = s.approval(c, tx, b.PairingID, h.Identity())
		if e != nil {
			return e
		}
		historical, e = s.completionTime(c, pair, ref.WalletID, v)
		if e != nil {
			return e
		}
		x, op, ev, e = n.completionMaterial(c, tx, ref, v, historical)
		if e != nil {
			return e
		}
		if op.Grant.Body.PairingID != b.PairingID || x.Intent.Binding.Version != b.Version {
			return core.ErrScopeMismatch
		}
		return nil
	})
	if e != nil {
		return p.Result{}, e
	}
	idx := 0
	if !local {
		idx = 1
	}
	if e = s.d.Refresh.CheckFile(ctx, ref, op.Statements[idx]); e != nil {
		return p.Result{}, e
	}
	if local {
		l, e := n.lease(ctx)
		if e != nil {
			return p.Result{}, e
		}
		pub, e := s.d.ResultRecipient(ctx, l, v.Recipient)
		if e != nil || base.OwnerRecipientID(pub) != v.Recipient.KeyID || s.d.RecipientVersion != v.Recipient.Version {
			return p.Result{}, core.ErrScopeMismatch
		}
	}
	if !ready {
		remoteKind := p.RecoveryReady
		remoteState := "RECOVERY_READY"
		if local {
			remoteKind = p.RecoveryCompleted
			remoteState = "RECOVERY_COMPLETED"
		}
		peerID := string(v.Recovery)
		if !local {
			r, e := decodeSignedPeerRecord(s.d.PeerCodec, s.d.Identity, v.Peer)
			if e != nil {
				return p.Result{}, e
			}
			peerID = r.Body.ID
		}
		peer, e := s.verifyRemoteRecord(ctx, pair, v.Peer, remoteKind, peerID)
		if e != nil {
			return p.Result{}, e
		}
		var att completionEvidence
		expected := ev
		expected.Package = op.Statements[1-idx].Package
		if peer.Body.State != remoteState || json.Unmarshal(peer.Body.Payload, &att) != nil || att != expected {
			return p.Result{}, core.ErrScopeMismatch
		}
	}
	data, e := json.Marshal(ev)
	if e != nil {
		return p.Result{}, e
	}
	head := p.Head{Instance: s.d.Instance, Kind: kind, ID: recordID}
	receipt, e := s.signRecordFor(ctx, h, head, pair, state, data, hash, string(b.OperationID))
	if e != nil {
		return p.Result{}, e
	}
	effects := []recordEffect{{head, receipt}}
	if !ready {
		st := walletState{Binding: x.Intent.Binding, OwnerProof: q.Proof, AuthorityInstance: x.Intent.Source.LocalInstance}
		bind, e := s.prepareWalletRecord(ctx, h, st, b.PairingID, "ACTIVE", v.Peer, hash, string(b.OperationID))
		if e != nil {
			return p.Result{}, e
		}
		effects = append(effects, bind)
		if !local {
			ph, e := s.recordHead(ctx, p.PolicyRecord, string(ref.WalletID))
			if e != nil {
				return p.Result{}, e
			}
			raw, e := json.Marshal(policyState{Manifest: v.Manifest, Possession: v.Possession, BindingHash: ev.Binding, Authority: s.d.Role, VerifiedAt: receipt.Body.UpdatedAt})
			if e != nil {
				return p.Result{}, e
			}
			policyRec, e := s.signRecordFor(ctx, h, ph, pair, "ACTIVE", raw, hash, string(b.OperationID))
			if e != nil {
				return p.Result{}, e
			}
			if ph.Version+1 != ev.Version {
				return p.Result{}, core.ErrVersionConflict
			}
			effects = append(effects, recordEffect{ph, policyRec})
		}
	}
	wire, e := encodeSignedPeerRecord(s.d.PeerCodec, s.d.Identity, receipt)
	if e != nil {
		return p.Result{}, e
	}
	_, e = s.d.Replay.Execute(ctx, owner, identity.ReplayExecution{OperationID: b.OperationID, BodyType: q.Proof.Message.Header.BodyType, BodyHash: hash}, func(c context.Context, tx storage.TxPorts, _ core.OperationRef) ([]byte, error) {
		if e := s.current(c, tx, owner, h.Identity()); e != nil {
			return nil, e
		}
		_, _, fresh, e := n.completionMaterial(c, tx, ref, v, historical)
		if e != nil {
			return nil, e
		}
		if fresh != ev {
			return nil, core.ErrVersionConflict
		}
		manifest, e := s.d.Policies.DecodeSignedManifest(v.Manifest)
		if e != nil {
			return nil, e
		}
		if e = tx.Identity().ClaimAgentWallet(c, ref, manifest.Manifest.Fields().Agent.Key); e != nil {
			return nil, e
		}
		if e = s.applyEffects(c, tx, effects); e != nil {
			return nil, e
		}
		if !ready {
			if e = tx.DeviceRecovery().Activate(c, ref, v.Recovery, receipt.Body.UpdatedAt); e != nil {
				return nil, e
			}
		}
		return wire, nil
	})
	return p.Result{State: state, Payload: wire}, e
}
