package pairing

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	p "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	variant "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/replacement"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

// A request may advance to a later confirmation or become permanently closed.
// A closed request and a B spend authorization are mutually exclusive.
type paymentDecision struct {
	Ref    job.JobRef
	Plan   [32]byte
	Proof  [32]byte
	Issued identity.MessageTime
}

func (d paymentDecision) state() string {
	if d.Proof == ([32]byte{}) {
		return "CLOSED"
	}
	return "RENEWED"
}

func (s *Sessions) fencePayment(ctx context.Context, pn peerPrincipal, h identity.DeviceKeyHandle) (p.Result, error) {
	cmd := pn.request.Body
	var d paymentDecision
	if json.Unmarshal(cmd.Payload, &d) != nil || d.Ref.Validate() != nil || d.Ref.Wallet != (core.WalletRef{InstanceID: pn.remote.Instance, WalletID: cmd.WalletID}) || d.Ref.Environment != s.d.Environment || d.Plan == ([32]byte{}) || (d.Proof == ([32]byte{})) != (d.Issued == 0) {
		return p.Result{}, core.ErrScopeMismatch
	}
	head, e := s.recordHead(ctx, p.PaymentRecovery, p.PaymentRecoveryID(d.Ref.Wallet, d.Ref.RequestID))
	if e != nil {
		return p.Result{}, e
	}
	decision, e := s.signRecordFor(ctx, h, head, pn.pair, d.state(), cmd.Payload, sha256.Sum256(cmd.Payload), d.Ref.RequestID)
	if e != nil {
		return p.Result{}, e
	}
	reserved := false
	e = s.d.Store.WithinTransaction(storage.PeerAdmission(ctx), func(tx storage.TxPorts) error {
		c := tx.Context()
		if e := tx.AuthorityStateRecoveryGuard().CheckSigning(c, core.RolePolicy); e != nil {
			return e
		}
		if e := s.peerWalletCurrent(c, tx, cmd); e != nil {
			return e
		}
		old, e := tx.Peering().Get(c, s.d.Instance, p.PaymentRecovery, p.PaymentRecoveryID(d.Ref.Wallet, d.Ref.RequestID))
		if e == nil {
			var prior paymentDecision
			if json.Unmarshal(old.Body.Payload, &prior) != nil || old.Body.PairingID != pn.pair.PairingID || prior.Ref != d.Ref || prior.Plan != d.Plan {
				return core.ErrScopeMismatch
			}
			if prior == d {
				return nil
			}
			if prior.state() == "CLOSED" || (d.state() == "RENEWED" && d.Issued <= prior.Issued) {
				return core.ErrVersionConflict
			}
		} else if !errors.Is(e, core.ErrNotFound) {
			return e
		}
		// Reserve checks the same decision in its write transaction. If it already
		// committed, neither replacement nor Nonce release is allowed here.
		_, e = tx.Peering().Get(c, s.d.Instance, p.SpendAuthorization, d.Ref.RequestID)
		if e == nil {
			reserved = true
			return nil
		}
		if !errors.Is(e, core.ErrNotFound) {
			return e
		}
		return tx.Peering().Append(c, head, decision)
	})
	if reserved {
		return p.Result{State: "RESERVATION_RECORDED", Payload: cmd.Payload}, e
	}
	return p.Result{State: d.state(), Payload: cmd.Payload}, e
}

// Persist B's signed response before letting the signing worker use the new
// proof, or letting A's explicit abort transaction release its nonce.
func (n *TaskParticipant) RecoverPayment(ctx context.Context, ref job.JobRef, plan [32]byte, proof *identity.SignedAgentRequest) error {
	s := n.s
	d := paymentDecision{Ref: ref, Plan: plan}
	var raw []byte
	var e error
	if proof != nil {
		raw, e = s.d.Identity.EncodeSignedAgentRequest(*proof)
		if e != nil {
			return e
		}
		d.Proof = identity.ProofDigest(identity.DomainAgentRequest, raw)
		d.Issued = proof.Message.Replay.IssuedAt
	}
	payload, e := json.Marshal(d)
	if e != nil {
		return e
	}
	head, e := s.recordHead(ctx, p.PaymentRecovery, p.PaymentRecoveryID(ref.Wallet, ref.RequestID))
	if e != nil {
		return e
	}
	reply, e := n.paymentPeer(ctx, ref.Wallet, p.RecoverPayment, payload)
	if e != nil {
		return e
	}
	if reply.State == "RESERVATION_RECORDED" && bytes.Equal(reply.Payload, payload) {
		if err := n.RecoverReservation(ctx, ref); err != nil {
			return err
		}
		return core.ErrSigningUncertain
	}
	if reply.State != d.state() || !bytes.Equal(reply.Payload, payload) {
		return core.ErrScopeMismatch
	}
	h, e := n.device(ctx)
	if e != nil {
		return e
	}
	defer h.Destroy()
	pair, e := n.signingPair(ctx, h, ref.Wallet)
	if e != nil {
		return e
	}
	evidence, e := json.Marshal(p.PaymentRecoveryEvidence{Wallet: ref.Wallet.WalletID, Plan: plan, Proof: raw, Receipt: reply.Receipt})
	if e != nil {
		return e
	}
	mirror, e := s.signRecordFor(ctx, h, head, pair, d.state(), evidence, sha256.Sum256(payload), ref.RequestID)
	if e != nil {
		return e
	}
	return s.d.Store.WithinTransaction(storage.PeerAdmission(ctx), func(tx storage.TxPorts) error {
		c := tx.Context()
		j, e := tx.Transactions().GetJob(c, ref)
		if e != nil {
			return e
		}
		if j.State != job.AgentConfirmed || [32]byte(j.Plan.Hash) != plan || j.Attempt.ID != "" {
			return core.ErrInvalidTransition
		}
		existing, e := tx.Peering().Get(c, s.d.Instance, p.PaymentRecovery, p.PaymentRecoveryID(ref.Wallet, ref.RequestID))
		if e == nil && existing.Body.SourceHash == mirror.Body.SourceHash {
			return nil
		}
		if e != nil && !errors.Is(e, core.ErrNotFound) {
			return e
		}
		return tx.Peering().Append(c, head, mirror)
	})
}

func (n *TaskParticipant) rememberWalletBlock(ctx context.Context, ref job.JobRef) error {
	s := n.s
	if s.d.ReadWalletLease == nil {
		return nil
	}
	local := s.d.ReadWalletLease(ctx, ref.Wallet)
	remote, reservation := n.PeerWalletLease(ctx, ref.Wallet, ref.RequestID)
	if reservation == "RESERVATION_RECORDED" {
		return n.RecoverReservation(ctx, ref)
	}
	leases := core.WalletLeaseView{Local: local, Policy: &remote}
	blocked := leases.Blocker()
	if blocked == nil {
		return nil
	}
	key := p.PaymentRecoveryID(ref.Wallet, ref.RequestID)
	head, e := s.recordHead(ctx, p.PaymentBlocked, key)
	if e != nil {
		return e
	}
	if head.Version > 0 {
		old, e := s.record(ctx, p.PaymentBlocked, key)
		if e != nil {
			return e
		}
		if old.Body.State == blocked.Error() {
			return nil
		}
	}
	h, e := n.device(ctx)
	if e != nil {
		return e
	}
	defer h.Destroy()
	pair, e := n.signingPair(ctx, h, ref.Wallet)
	if e != nil {
		return e
	}
	raw, e := json.Marshal(core.PaymentBlockView{Reason: blocked.Error(), Leases: leases, ObservedAt: s.d.Now().UnixMilli()})
	if e != nil {
		return e
	}
	record, e := s.signRecordFor(ctx, h, head, pair, blocked.Error(), raw, sha256.Sum256(raw), ref.RequestID)
	if e != nil {
		return e
	}
	return s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		j, e := tx.Transactions().GetJob(tx.Context(), ref)
		if e != nil {
			return e
		}
		if j.State != job.AgentConfirmed {
			return nil
		}
		return tx.Peering().Append(tx.Context(), head, record)
	})
}

// Recover only the already committed receipt. The existing quota and signing
// reconcilers use its original session and enforce their own final gates.
func (n *TaskParticipant) RecoverReservation(ctx context.Context, ref job.JobRef) error {
	s := n.s
	_, err := s.record(ctx, p.SpendAuthorization, ref.RequestID)
	if err == nil {
		return nil
	}
	if !errors.Is(err, core.ErrNotFound) {
		return err
	}
	reply, err := n.paymentPeer(ctx, ref.Wallet, p.PaymentReceipt, []byte(ref.RequestID))
	if err != nil {
		return err
	}
	h, err := n.device(ctx)
	if err != nil {
		return err
	}
	defer h.Destroy()
	pair, err := n.signingPair(ctx, h, ref.Wallet)
	if err != nil {
		return err
	}
	receipt, err := s.verifyRemoteRecord(ctx, pair, reply.Payload, p.SpendAuthorization, ref.RequestID)
	if err != nil {
		return err
	}
	var grant SignAuthorization
	if reply.State != "RESERVATION_RECORDED" || receipt.Body.State != "RESERVED" || receipt.Body.Version != 1 ||
		json.Unmarshal(receipt.Body.Payload, &grant) != nil || grant.Entry.Validate() != nil || grant.Entry.State != quota.Reserved ||
		grant.Entry.Source != "" || grant.Entry.ID != ref.RequestID || receipt.Proof.Message.Request.RequestID != ref.RequestID || grant.Agent.Validate() != nil {
		return core.ErrScopeMismatch
	}
	head := p.Head{Instance: s.d.Instance, Kind: p.SpendAuthorization, ID: ref.RequestID}
	mirror, err := s.signRecordFor(ctx, h, head, pair, "MIRRORED", reply.Payload, receipt.Proof.Message.Header.BodyHash, ref.RequestID)
	if err != nil {
		return err
	}
	return s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		expected := ref
		expected.Wallet.InstanceID = pair.Devices.Policy.Instance
		if grant.Entry.Ref != expected {
			return core.ErrScopeMismatch
		}
		if err := s.checkRecoveredReservation(c, tx, ref, grant); err != nil {
			return err
		}
		old, err := tx.Peering().Get(c, head.Instance, head.Kind, head.ID)
		if err == nil {
			if !bytes.Equal(old.Body.Payload, reply.Payload) {
				return core.ErrScopeMismatch
			}
			return nil
		}
		if !errors.Is(err, core.ErrNotFound) {
			return err
		}
		return tx.Peering().Append(c, head, mirror)
	})
}

// Match the signed historical receipt to the exact proof committed by A.
// Expired authorizations can still be reconciled, never extended or renewed here.
func (s *Sessions) checkRecoveredReservation(c context.Context, tx storage.TxPorts, ref job.JobRef, grant SignAuthorization) error {
	if grant.Variant != nil {
		r, err := tx.Replacements().Get(c, ref)
		if err != nil {
			return err
		}
		if r.State != variant.Confirmed || r.Request.Proof.Agent == nil || r.Confirmation == nil || r.Confirmation.Agent == nil {
			return core.ErrInvalidTransition
		}
		agent, err := tx.Replacements().SourceAgent(c, r)
		if err != nil {
			return err
		}
		if agent == nil || agent.Credential.AgentID != grant.Agent.AgentID || agent.Credential.CredentialVersion != grant.Agent.CredentialVersion ||
			agent.BindingVersion != grant.Agent.BindingVersion || agent.KeyID != grant.Agent.Key.KeyID {
			return core.ErrScopeMismatch
		}
		raw, err := s.d.Identity.EncodeSignedAgentRequest(*r.Request.Proof.Agent)
		if err != nil {
			return err
		}
		b := r.Request.Body
		binding, slot := r.Plan.Header().Binding, r.Slot
		binding.Wallet.InstanceID = grant.Entry.Ref.Wallet.InstanceID
		slot.Account.InstanceID = grant.Entry.Ref.Wallet.InstanceID
		if *grant.Variant != (variantOrigin{Parent: b.Source.RequestID, Kind: b.Kind, GrantHash: b.GrantHash}) ||
			grant.Entry.Plan.Hash != r.PlanHash || grant.Entry.Plan.Binding != binding || grant.Entry.Plan.SchemaVersion != r.Plan.Header().PlanVersion ||
			grant.Entry.Slot != slot || grant.Entry.ProofHash != r.ConfirmationHash || grant.IntentProofHash != identity.ProofDigest(identity.DomainAgentRequest, raw) ||
			grant.Entry.ValidUntil.After(r.ValidUntil) {
			return core.ErrScopeMismatch
		}
		return nil
	}
	records, err := tx.Transactions().ConfirmedPlan(c, ref)
	if err != nil {
		return err
	}
	original := records.Confirmation
	if grant.Entry.Plan.Hash != original.Job.Plan.Hash || grant.Entry.Slot.Generation != original.Request.Body.NonceGeneration || grant.Agent.Key.KeyID != original.Job.Agent.KeyID {
		return core.ErrScopeMismatch
	}
	proofHash := original.Job.ConfirmationProofHash
	renewed, err := tx.Peering().Get(c, s.d.Instance, p.PaymentRecovery, p.PaymentRecoveryID(ref.Wallet, ref.RequestID))
	if err == nil {
		var evidence p.PaymentRecoveryEvidence
		if renewed.Body.State != "RENEWED" || json.Unmarshal(renewed.Body.Payload, &evidence) != nil {
			return core.ErrInvalidTransition
		}
		proofHash = identity.ProofDigest(identity.DomainAgentRequest, evidence.Proof)
	} else if !errors.Is(err, core.ErrNotFound) {
		return err
	}
	if grant.Entry.ProofHash != proofHash {
		return core.ErrScopeMismatch
	}
	return nil
}
