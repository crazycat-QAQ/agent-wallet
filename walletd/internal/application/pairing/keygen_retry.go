package pairing

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	base "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

// The creation workflow must resolve both permanently recorded
// Device receipts inside this UOW. Return ErrWalletCreationUncertain if there
// is a usable candidate, open commit, unisolated execution or missing fact.
// No caller-supplied receipt, flag or Session state is a substitute.
type KeygenRecovery interface {
	// Both nodes must permanently nominate the same single successor before
	// producing these receipts. A new Owner signature cannot remove this fence.
	Retirement(context.Context, storage.TxPorts, m.Record) (storage.KeygenRetirement, error)
}

func (s *Sessions) retirementProofs(ctx context.Context, tx storage.TxPorts, r m.Record, asOf identity.MessageTime) (storage.KeygenRetirement, error) {
	var zero storage.KeygenRetirement
	if s.d.KeygenRecovery == nil {
		return zero, core.ErrAuthorizationUnavailable
	}
	retired, e := s.d.KeygenRecovery.Retirement(ctx, tx, r)
	if e != nil {
		return zero, e
	}
	intent := retired.Nomination
	hash, e := intent.Hash()
	if e != nil || intent.PreviousID != r.Descriptor.Scope.SessionID || intent.PreviousDescriptor != r.DescriptorHash || intent.CreationID != r.Descriptor.Scope.Operation.WalletCreationID {
		return zero, core.ErrScopeMismatch
	}
	for _, item := range []struct {
		party m.Participant
		proof identity.SignedPeerEnvelope
	}{{r.Descriptor.Local, retired.Local}, {r.Descriptor.Policy, retired.Policy}} {
		if m.CheckKeygenRetirement(r, item.party.Device.Role, item.proof, hash, asOf) != nil || s.d.Signatures.VerifyPeerEnvelope(ctx, item.party.Device.Key.PublicKey, item.proof) != nil {
			return zero, core.ErrAuthenticationFailed
		}
	}
	return retired, nil
}

// The creation service calls this in its own disposition transaction, so an
// offline Owner can discover the change with the same cursor as session events.
func (s *Sessions) PublishKeygenRetryReady(ctx context.Context, tx storage.TxPorts, old m.Record) error {
	if s == nil || ctx == nil || tx == nil || old.Validate() != nil {
		return core.ErrInvalidArgument
	}
	now := identity.MessageTime(s.d.Now().UnixMilli())
	retired, e := s.retirementProofs(ctx, tx, old, now)
	if e != nil {
		return e
	}
	return tx.MPCSessions().PublishKeygenRetirement(ctx, old, retired, now)
}

type ownerRetryProposal struct {
	Nomination    []byte `json:"nomination"`
	LocalReceipt  []byte `json:"local_receipt"`
	PolicyReceipt []byte `json:"policy_receipt"`
}

func (s *Sessions) setRetryAction(ctx context.Context, tx storage.TxPorts, view *keygenView) error {
	v := view.Latest
	if v == nil || (v.State != m.Unknown && v.State != m.Aborted) {
		return nil
	}
	_, e := tx.MPCSessions().KeygenRetry(ctx, v.SessionID)
	if e == nil {
		view.NextAction = "REAUTH_RECORDED"
		return nil
	}
	if !errors.Is(e, core.ErrNotFound) {
		return e
	}
	if s.d.KeygenRecovery == nil || v.Kind != "OWNER_REAUTH_REQUIRED" {
		return nil
	}
	old, e := tx.MPCSessions().Get(ctx, v.SessionID)
	if e != nil {
		return e
	}
	res, e := s.retirementProofs(ctx, tx, old.Record, identity.MessageTime(s.d.Now().UnixMilli()))
	if errors.Is(e, core.ErrNotFound) || errors.Is(e, core.ErrWalletCreationUncertain) || errors.Is(e, core.ErrAuthorizationUnavailable) || errors.Is(e, core.ErrAuthenticationExpired) {
		return nil
	}
	if e != nil {
		return e
	}
	digest, e := res.Nomination.Hash()
	if e != nil || v.SuccessorID != res.Nomination.NextID || v.ProposalHash != hex.EncodeToString(digest[:]) {
		return core.ErrScopeMismatch
	}
	proposal := new(ownerRetryProposal)
	proposal.Nomination, e = res.Nomination.Encode()
	if e != nil {
		return e
	}
	proposal.LocalReceipt, e = s.d.Identity.EncodeSignedPeerEnvelope(res.Local)
	if e != nil {
		return e
	}
	proposal.PolicyReceipt, e = s.d.Identity.EncodeSignedPeerEnvelope(res.Policy)
	if e != nil {
		return e
	}
	view.Proposal = proposal
	view.NextAction = "OWNER_REAUTH_REQUIRED"
	return nil
}

func (s *Sessions) reauthorizeKeygen(ctx context.Context, lease secret.InstanceUnlockLease, q model.OwnerRequest) (model.Result, error) {
	var zero model.Result
	if s == nil || ctx == nil {
		return zero, core.ErrInvalidArgument
	}
	if e := s.enter(ctx); e != nil {
		return zero, e
	}
	defer s.leave()
	p, e := s.peerOwner(ctx, q, identity.ActionOwnerKeygenReauthorize)
	if e != nil {
		return zero, e
	}
	intent, e := model.DecodeKeygenRetryIntent(q.Body.Payload)
	if e != nil {
		return zero, e
	}
	if intent.ValidUntil-intent.ValidFrom > m.MaxSessionLifetimeMillis || intent.ValidUntil > p.Expiry() || intent.ValidUntil <= p.IssuedAt() || intent.ValidUntil-p.IssuedAt() > m.MaxSessionLifetimeMillis {
		return zero, core.ErrAuthenticationExpired
	}
	h, e := s.device(ctx, lease)
	if e != nil {
		return zero, e
	}
	defer h.Destroy()
	// Same intent hash on A and B; each outer Owner proof still targets its
	// own instance/replay chain. Nobody starts a handler in this operation.
	digest, e := intent.Hash()
	if e != nil {
		return zero, e
	}
	out := model.Result{State: "KEYGEN_REAUTH_RECORDED", Version: q.Body.Version, Hash: hex.EncodeToString(digest[:]), Payload: append([]byte(nil), q.Body.Payload...)}
	body, e := json.Marshal(out)
	if e != nil {
		return zero, e
	}
	record, e := s.signRecord(ctx, h, model.Head{Instance: s.d.Instance, Kind: model.PairRuntime, ID: q.Body.PairingID}, q.Body.PairingID, out.State, body, p.ProofHash(), string(q.Body.OperationID))
	if e != nil {
		return zero, e
	}
	out.Receipt, e = encodeSignedPeerRecord(s.d.PeerCodec, s.d.Identity, record)
	if e != nil {
		return zero, e
	}
	return s.ownerResult(ctx, p, q, func(call context.Context, tx storage.TxPorts) error {
		if e := s.current(call, tx, p, h.Identity()); e != nil {
			return e
		}
		task, x := tx.OwnerTasks().Get(call, s.d.Instance, core.OperationID(intent.CreationID))
		if x == nil && task.Task.Wallet.WalletID == q.Body.WalletID {
			return core.ErrAuthorizationDenied
		}
		if x != nil && !errors.Is(x, core.ErrNotFound) {
			return x
		}
		return s.claimRetired(call, tx, q, intent, digest, h)

	}, out)
}

func (s *Sessions) claimRetired(call context.Context, tx storage.TxPorts, q model.OwnerRequest, intent model.KeygenRetryIntent, digest identity.MessageDigest, h identity.DeviceKeyHandle) error {
	if _, e := s.approval(call, tx, q.Body.PairingID, h.Identity()); e != nil {
		return e
	}
	_, bound, e := s.activeWallet(call, tx, q.Body.PairingID, q.Body.WalletID)
	if e != nil {
		return e
	}
	bh, e := s.d.Codec.HashWalletBinding(bound.Binding)
	if e != nil || bound.Binding.Version != q.Body.Version {
		return core.ErrScopeMismatch
	}
	scope := storage.KeygenReportScope{WalletID: q.Body.WalletID, BindingHash: bh}
	if _, err := tx.MPCSessions().KeygenRetry(call, intent.PreviousID); err == nil {
		return core.ErrIdempotencyConflict
	} else if !errors.Is(err, core.ErrNotFound) {
		return err
	}
	latest, e := tx.MPCSessions().LatestKeygen(call, scope, intent.CreationID)
	if e != nil {
		return e
	}
	if latest.SessionID != intent.PreviousID || latest.Kind != "OWNER_REAUTH_REQUIRED" || latest.SuccessorID != intent.NextID || (latest.State != m.Unknown && latest.State != m.Aborted) {
		return core.ErrInvalidTransition
	}
	old, e := tx.MPCSessions().Get(call, intent.PreviousID)
	if e != nil {
		return e
	}
	if old.Record.DescriptorHash != intent.PreviousDescriptor || old.Record.Descriptor.Scope.Operation.OwnerCommandHash == digest {
		return core.ErrScopeMismatch
	}
	retirement, e := s.retirementProofs(call, tx, old.Record, q.Proof.Message.IssuedAt)
	if errors.Is(e, core.ErrWalletCreationUncertain) || errors.Is(e, core.ErrNotFound) {
		return core.ErrInvalidTransition
	}
	if e != nil {
		return e
	}
	if retirement.Nomination != intent.Nomination() {
		return core.ErrScopeMismatch
	}
	now := identity.MessageTime(s.d.Now().UnixMilli())
	if intent.ValidFrom < old.Record.Descriptor.CreatedAt || now < intent.ValidFrom || now >= intent.ValidUntil {
		return core.ErrAuthenticationExpired
	}
	if e = tx.MPCSessions().PublishKeygenRetirement(call, old.Record, retirement, now); e != nil {
		return e
	}
	return tx.MPCSessions().ClaimKeygenRetry(call, old.Record, storage.KeygenRetryGrant{PreviousID: intent.PreviousID, NextID: intent.NextID, IntentHash: hex.EncodeToString(digest[:]), PairingID: q.Body.PairingID, OwnerProof: q.Proof, LocalReceipt: retirement.Local, PolicyReceipt: retirement.Policy, ValidFrom: intent.ValidFrom, ValidUntil: intent.ValidUntil})
}

func (s *Sessions) reauthorizeTask(ctx context.Context, lease secret.InstanceUnlockLease, q model.OwnerRequest) (model.Result, error) {
	ctx = storage.PeerAdmission(ctx)
	if e := s.enter(ctx); e != nil {
		return model.Result{}, e
	}
	defer s.leave()
	intent, e := model.DecodeKeygenRetryIntent(q.Body.Payload)
	if e != nil {
		return model.Result{}, e
	}
	bh, e := s.d.PeerCodec.HashPeerCommand(q.Body)
	if e != nil || model.CheckTaskRetryEnvelope(q.Body, q.Proof, bh, intent) != nil {
		return model.Result{}, core.ErrAuthenticationFailed
	}
	digest, e := intent.Hash()
	if e != nil {
		return model.Result{}, e
	}
	h, e := s.device(ctx, lease)
	if e != nil {
		return model.Result{}, e
	}
	defer h.Destroy()
	e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		if e := s.deviceCurrent(c, tx, h.Identity()); e != nil {
			return e
		}
		owner, x := tx.Identity().GetActiveOwner(c, s.d.Instance)
		hdr := q.Proof.Message.Header
		if x != nil || owner.Key.KeyID != hdr.KeyID || uint64(owner.Ref.CredentialVersion) != uint64(hdr.CredentialVersion) || s.d.Signatures.VerifyOwnerCommand(c, owner.Key.PublicKey, q.Proof) != nil {
			return core.ErrAuthenticationFailed
		}
		t, x := tx.OwnerTasks().Get(c, s.d.Instance, core.OperationID(intent.CreationID))
		if x != nil || t.Phase != base.TaskWalletConfirmed || t.Task.Pair.PairingID != q.Body.PairingID || t.Task.Wallet.WalletID != q.Body.WalletID || t.Task.Wallet.Version != q.Body.Version || t.Task.Pair.Devices.Local.Instance != q.Body.Instance || s.checkDevices(t.Task.Pair.Devices, h.Identity()) != nil {
			return core.ErrScopeMismatch
		}
		if granted, x := tx.MPCSessions().KeygenRetry(c, intent.PreviousID); x == nil {
			if granted.OwnerProof != q.Proof {
				return core.ErrIdempotencyConflict
			}
			return nil
		} else if !errors.Is(x, core.ErrNotFound) {
			return x
		}
		if t.SessionID != intent.PreviousID {
			return core.ErrScopeMismatch
		}
		return s.claimRetired(c, tx, q, intent, digest, h)
	})
	if e != nil {
		return model.Result{}, e
	}
	return model.Result{State: "KEYGEN_REAUTH_RECORDED", Hash: hex.EncodeToString(digest[:]), Version: q.Body.Version}, nil
}
