package pairing

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	op "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/operations"
	"slices"
	"time"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	base "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	p "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/signing"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	port "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

type spendExchange struct {
	ch    port.SigningChannel
	proof []byte
}

func (x spendExchange) Call(c context.Context, _, _ string, q p.PeerRequest) (p.Result, error) {
	out, err := x.ch.Reserve(c, q, x.proof)
	if errors.Is(err, core.ErrAuthenticationUnavailable) || errors.Is(err, core.ErrInvalidMessageEncoding) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return p.Result{}, errors.Join(core.ErrCommitUnknown, err)
	}
	return out, err
}
func (n *TaskParticipant) signingPair(ctx context.Context, h identity.DeviceKeyHandle, w core.WalletRef) (pair base.Authorization, err error) {
	s := n.s
	err = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		r, e := tx.Peering().Get(tx.Context(), s.d.Instance, p.WalletBinding, string(w.WalletID))
		if e != nil {
			return e
		}
		if _, _, e = s.activeWallet(tx.Context(), tx, r.Body.PairingID, w.WalletID); e != nil {
			return e
		}
		pair, e = s.approval(tx.Context(), tx, r.Body.PairingID, h.Identity())
		return e
	})
	return
}
func (n *TaskParticipant) resultPair(ctx context.Context, h identity.DeviceKeyHandle, ref job.JobRef) (base.Authorization, error) {
	var pair base.Authorization
	e := n.s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		_, e := tx.DeviceRecovery().Cancellation(tx.Context(), ref.Wallet, ref.RequestID)
		if e != nil {
			return e
		}
		_, op, _, e := n.recoveryGeneration(tx.Context(), tx, ref.Wallet)
		if e != nil {
			return e
		}
		pair, e = n.s.approval(tx.Context(), tx, op.Grant.Body.PairingID, h.Identity())
		return e
	})
	if errors.Is(e, core.ErrNotFound) {
		return n.signingPair(ctx, h, ref.Wallet)
	}
	return pair, e
}
func (n *TaskParticipant) ReserveSigning(ctx context.Context, ref job.JobRef) (wire []byte, status string, failure error) {
	s := n.s
	if s.d.Role != core.RoleLocal || ref.Wallet.InstanceID != s.d.Instance {
		return nil, "", core.ErrScopeMismatch
	}
	// A durable local result is authoritative for delivery even when B is offline.
	var saved, unresolved []byte
	err := s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		cp, e := tx.MPCSessions().Commitment(c, ref.Wallet, ref.RequestID)
		if errors.Is(e, core.ErrNotFound) {
			close, x := tx.Peering().Get(c, s.d.Instance, p.QuotaDecision, ref.RequestID)
			if x == nil && close.Body.State == "RELEASED" {
				return core.ErrInvalidTransition
			}
			if x != nil && !errors.Is(x, core.ErrNotFound) {
				return x
			}
			mirror, x := tx.Peering().Get(c, s.d.Instance, p.SpendAuthorization, ref.RequestID)
			if errors.Is(x, core.ErrNotFound) {
				return nil
			}
			if x != nil {
				return x
			}
			r, x := decodeSignedPeerRecord(s.d.PeerCodec, s.d.Identity, mirror.Body.Payload)
			if x != nil {
				return x
			}
			session, x := tx.MPCSessions().Get(c, signSessionID(r.Proof.Message.Header.BodyHash))
			if errors.Is(x, core.ErrNotFound) {
				return nil
			}
			if x != nil {
				return x
			}
			if session.Record.Descriptor.Scope.WalletID != ref.Wallet.WalletID {
				return core.ErrScopeMismatch
			}
			if session.Record.State != m.Created {
				unresolved = mirror.Body.Payload
			}
			return nil
		}
		if e != nil {
			return e
		}
		saved, e = n.checkpointReceipt(c, tx, ref, cp)
		return e
	})
	if err != nil {
		return nil, "", err
	}
	if len(saved) > 0 {
		return saved, "EXPOSED", nil
	}
	if len(unresolved) > 0 {
		if e := n.RecoverSign(ctx, ref); e != nil {
			return nil, "UNKNOWN", errors.Join(core.ErrSigningUncertain, e)
		}
		return unresolved, "EXPOSED", nil
	}
	dialer, ok := s.caller.(port.SigningDialer)
	if !ok {
		return nil, "", core.ErrAuthorizationUnavailable
	}
	ctx, stop := context.WithTimeout(storage.PeerAdmission(ctx), 60*time.Second)
	defer stop()
	ctx = op.WithSigningTrace(ctx, core.RoleLocal, ref.RequestID)
	failurePoint := op.SignReserve
	defer func() { op.SignFailure(ctx, failurePoint, failure) }()
	h, e := n.device(ctx)
	if e != nil {
		return nil, "", e
	}
	defer h.Destroy()
	pair, e := n.signingPair(ctx, h, ref.Wallet)
	if e != nil {
		return nil, "", e
	}
	remote := string(pair.Devices.Policy.Instance)
	ch, e := dialer.DialSigning(ctx, pair.PairingID, remote, ref.RequestID)
	if e != nil {
		return nil, "", e
	}
	defer ch.Close()
	if e = n.ensurePolicy(ctx, pair.PairingID, ref.Wallet.WalletID, remote, ch); e != nil {
		return nil, "", e
	}
	var v SigningProof
	e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		var err error
		v, err = s.localSigningProof(tx.Context(), tx, ref)
		return err
	})
	if e != nil {
		return nil, "", e
	}
	v.Recipient, e = n.localRecipient(ctx, ref)
	if e != nil {
		return nil, "", e
	}
	raw, e := json.Marshal(v)
	if e != nil {
		return nil, "", e
	}
	digest := sha256.Sum256(raw)
	now := identity.MessageTime(s.d.Now().UnixMilli())
	cmd := p.Command{OperationID: core.OperationID(ref.RequestID), WalletID: ref.Wallet.WalletID, Version: v.Binding, Profile: remote}
	op.Event(ctx, op.PeerReserve, op.Started, ref.RequestID)
	result, _, e := s.callUsing(ctx, spendExchange{ch, raw}, h, pair, cmd, p.SignReserve, digest[:], now, now+60000)
	if e != nil {
		op.Event(ctx, op.PeerReserve, op.Failed, ref.RequestID)
		return nil, "", e
	}
	receipt, e := s.verifyRemoteRecord(ctx, pair, result.Payload, p.SpendAuthorization, ref.RequestID)
	if e != nil {
		return nil, "", errors.Join(core.ErrCommitUnknown, e)
	}
	if receipt.Body.State != "RESERVED" || receipt.Body.Version != 1 || receipt.Proof.Message.Request.RequestID != ref.RequestID {
		return nil, "", errors.Join(core.ErrCommitUnknown, core.ErrScopeMismatch)
	}
	op.BindSignSession(ctx, signSessionID(receipt.Proof.Message.Header.BodyHash), time.Time{})
	op.SignMark(ctx, op.ReceiptReceived)
	var grant SignAuthorization
	if json.Unmarshal(receipt.Body.Payload, &grant) != nil || grant.Entry.Validate() != nil || grant.Entry.State != quota.Reserved {
		return nil, "", errors.Join(core.ErrCommitUnknown, core.ErrInvalidMessageEncoding)
	}
	if grant.Recipient == nil && v.Recipient != nil {
		v.Recipient = nil
		raw, e = json.Marshal(v)
		if e != nil {
			return nil, "", e
		}
		digest = sha256.Sum256(raw)
	}
	legacyStart := false
	if receipt.Body.SourceHash != digest && v.ObservationStart != 0 {
		legacy := v
		legacy.ObservationStart = 0
		encoded, err := json.Marshal(legacy)
		if err != nil {
			return nil, "", err
		}
		if sha256.Sum256(encoded) == receipt.Body.SourceHash {
			raw = encoded
			digest = receipt.Body.SourceHash
			legacyStart = true
		}
	}
	if receipt.Body.SourceHash != digest {
		return nil, "", core.ErrScopeMismatch
	}
	head := p.Head{Instance: s.d.Instance, Kind: p.SpendAuthorization, ID: ref.RequestID}
	mirror, e := s.signRecordFor(ctx, h, head, pair, "MIRRORED", result.Payload, receipt.Proof.Message.Header.BodyHash, ref.RequestID)
	if e != nil {
		return nil, "", errors.Join(core.ErrCommitUnknown, e)
	}
	e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		current, e := s.localSigningProof(c, tx, ref)
		if e != nil {
			return e
		}
		current.Recipient = v.Recipient
		if legacyStart {
			current.ObservationStart = 0
		}
		encoded, e := json.Marshal(current)
		if e != nil || !bytes.Equal(encoded, raw) {
			return core.ErrVersionConflict
		}
		f, e := s.SigningPolicy(c, tx, ref.Wallet, v.Config)
		if e != nil {
			return e
		}
		b, e := s.d.Confirmations.DecodeConfirmation(v.Confirmation)
		if e != nil {
			return e
		}
		plan, e := s.d.Plans.HashPlan(b.Plan)
		if e != nil {
			return e
		}
		if (grant.Quote != nil) != (b.Plan.Parameters().FeeContract == evm.AdditiveEstimateV1) {
			return core.ErrScopeMismatch
		}
		usage, e := s.variantUsage(f, b.Plan, v.Variant, grant.Quote)
		if e != nil {
			return e
		}
		entry := grant.Entry
		binding := b.Plan.Header().Binding
		binding.Wallet.InstanceID = pair.Devices.Policy.Instance
		nonce, _ := b.Plan.Parameters().Nonce.Uint64()
		expectedRef := job.JobRef{Environment: ref.Environment, Wallet: binding.Wallet, RequestID: ref.RequestID}
		if entry.Ref != expectedRef || entry.ID != ref.RequestID || entry.Plan.SchemaVersion != b.Plan.Header().PlanVersion ||
			entry.Plan.Hash != plan || entry.Plan.Binding != binding || entry.Slot.Nonce != nonce ||
			entry.Slot.Account.Address != b.Plan.Parameters().From || entry.Slot.Generation != b.NonceGeneration {
			return core.ErrScopeMismatch
		}
		if !sameRecipient(grant.Recipient, v.Recipient) || grant.Config != v.Config || grant.Binding != v.Binding || entry.PolicyVersion != f.PolicyVersion || entry.PolicyHash != v.Policy ||
			grant.Agent.Key != f.Agent.Key || grant.Agent.AgentID != f.Agent.AgentID || grant.Agent.BindingVersion != f.Agent.BindingVersion ||
			grant.Agent.CredentialVersion != f.Agent.CredentialVersion || grant.Agent.Status != f.Agent.Status || !slices.Equal(grant.Agent.Scopes, f.Agent.Scopes) {
			return core.ErrScopeMismatch
		}
		if grant.IntentProofHash != identity.ProofDigest(identity.DomainAgentRequest, v.IntentProof) || entry.ProofHash != identity.ProofDigest(identity.DomainAgentRequest, v.ConfirmationProof) ||
			!quota.SameUsage(entry.EVM, usage) || !s.d.Now().Before(entry.ValidUntil) || entry.ValidUntil.After(b.ValidUntil) || entry.ValidUntil.After(time.UnixMilli(int64(f.ExpiresAt))) {
			return core.ErrScopeMismatch
		}
		old, e := tx.Peering().Get(c, head.Instance, head.Kind, head.ID)
		if e == nil {
			if old.Body.SourceHash != mirror.Body.SourceHash || !bytes.Equal(old.Body.Payload, result.Payload) {
				return core.ErrIdempotencyConflict
			}
			return nil
		}
		if !errors.Is(e, core.ErrNotFound) {
			return e
		}
		return tx.Peering().Append(c, head, mirror)
	})
	if e != nil {
		return nil, "", errors.Join(core.ErrCommitUnknown, e)
	}
	op.SignMark(ctx, op.ReceiptMirrored)
	runner, ok := ch.(interface {
		RunSign(context.Context, m.Descriptor) error
	})
	if !ok {
		return result.Payload, "RESERVED", nil
	}
	failurePoint = op.Opening
	d, e := n.SignDescriptor(ctx, ref.RequestID)
	if e != nil {
		return nil, "", e
	}
	runErr := runner.RunSign(ctx, d)
	return n.signResult(ctx, ref, d, result.Payload, runErr)
}

// The same durable checkpoint governs the immediate response and a later retry.
// The final transport status is not evidence that an already sealed result was lost.
func (n *TaskParticipant) checkpointReceipt(c context.Context, tx storage.TxPorts, ref job.JobRef, cp signing.SignatureCommitment) ([]byte, error) {
	_, ph, e := storage.LocalSignPlan(c, tx, ref)
	if e != nil {
		return nil, e
	}
	if cp.Wallet != ref.Wallet || cp.RequestID != ref.RequestID || cp.PlanHash != ph {
		return nil, core.ErrScopeMismatch
	}
	mirror, e := tx.Peering().Get(c, n.s.d.Instance, p.SpendAuthorization, ref.RequestID)
	if e != nil {
		return nil, e
	}
	if mirror.Body.State != "MIRRORED" {
		return nil, core.ErrStorageFailure
	}
	if cp.SessionID != signSessionID(mirror.Body.SourceHash) {
		return nil, core.ErrScopeMismatch
	}
	return mirror.Body.Payload, nil
}
func (n *TaskParticipant) signResult(ctx context.Context, ref job.JobRef, d m.Descriptor, payload []byte, runErr error) ([]byte, string, error) {
	var saved []byte
	var state m.State
	lookup := n.s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		cp, e := tx.MPCSessions().Commitment(c, ref.Wallet, ref.RequestID)
		if e == nil {
			if cp.SessionID != d.Scope.SessionID || cp.PlanHash != d.Scope.Operation.PlanHash {
				return core.ErrScopeMismatch
			}
			saved, e = n.checkpointReceipt(c, tx, ref, cp)
			if e == nil && !bytes.Equal(saved, payload) {
				return core.ErrScopeMismatch
			}
			return e
		}
		if !errors.Is(e, core.ErrNotFound) {
			return e
		}
		row, e := tx.MPCSessions().Get(c, d.Scope.SessionID)
		if errors.Is(e, core.ErrNotFound) {
			return nil
		}
		if e != nil {
			return e
		}
		if row.Record.Descriptor != d {
			return core.ErrScopeMismatch
		}
		state = row.Record.State
		return nil
	})
	if lookup != nil {
		return nil, "UNKNOWN", errors.Join(core.ErrSigningUncertain, runErr, lookup)
	}
	if len(saved) > 0 {
		return saved, "EXPOSED", nil
	}
	// A completed transport can still lack a deliverable signature. Use
	// the same original-result path as a replay before reporting its state.
	if (runErr != nil || state == m.Completed) && ctx.Err() == nil {
		if err := n.RecoverSign(ctx, ref); err == nil {
			return payload, "EXPOSED", nil
		}
	}
	switch {
	case state == m.Completed || state == m.Unknown || errors.Is(runErr, core.ErrCommitUnknown) || errors.Is(runErr, core.ErrSigningUncertain):
		return nil, "UNKNOWN", errors.Join(core.ErrSigningUncertain, runErr)
	case runErr != nil:
		return nil, "", runErr
	default:
		return payload, "RESERVED", nil
	}
}
