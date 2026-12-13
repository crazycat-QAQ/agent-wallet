package pairing

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	p "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/policy"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/signing"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/mpc"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

type signingProofKey struct{}

// WithSigningProof carries the original proof bytes for this socket only.
// Policy rebuilds the plan from them and checks it against the stored receipt.
func WithSigningProof(ctx context.Context, raw []byte) context.Context {
	if ctx == nil || len(raw) == 0 {
		return ctx
	}
	return context.WithValue(ctx, signingProofKey{}, append([]byte(nil), raw...))
}

func signingProofFrom(ctx context.Context) []byte {
	raw, _ := ctx.Value(signingProofKey{}).([]byte)
	return raw
}

func (n *TaskParticipant) SignDescriptor(ctx context.Context, request string) (m.Descriptor, error) {
	var out m.Descriptor
	err := n.s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		d, _, e := n.rebuiltSign(tx.Context(), tx, request)
		out = d
		return e
	})
	if err != nil {
		return m.Descriptor{}, err
	}
	return out, nil
}

func (n *TaskParticipant) StoredSession(ctx context.Context, id string) (m.Record, error) {
	var out m.Record
	err := n.s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		row, e := tx.MPCSessions().Get(tx.Context(), id)
		if e != nil {
			return e
		}
		out = row.Record
		return nil
	})
	if err != nil {
		return m.Record{}, err
	}
	return out, nil
}

func (n *TaskParticipant) signReceipt(ctx context.Context, tx storage.TxPorts, request string) (p.SignedRecord, error) {
	row, e := tx.Peering().Get(ctx, n.s.d.Instance, p.SpendAuthorization, request)
	if e != nil {
		return p.SignedRecord{}, e
	}
	if n.s.d.Role != core.RoleLocal {
		return row, nil
	}
	if row.Body.State != "MIRRORED" {
		return p.SignedRecord{}, core.ErrScopeMismatch
	}
	return decodeSignedPeerRecord(n.s.d.PeerCodec, n.s.d.Identity, row.Body.Payload)
}

func (n *TaskParticipant) rebuiltSign(ctx context.Context, tx storage.TxPorts, request string) (m.Descriptor, SignAuthorization, error) {
	var grant SignAuthorization
	receipt, e := n.signReceipt(ctx, tx, request)
	if e != nil {
		return m.Descriptor{}, grant, e
	}
	if json.Unmarshal(receipt.Body.Payload, &grant) != nil || grant.Entry.Ref.Wallet.WalletID == "" {
		return m.Descriptor{}, grant, core.ErrInvalidMessageEncoding
	}
	ref := core.WalletRef{InstanceID: n.s.d.Instance, WalletID: grant.Entry.Ref.Wallet.WalletID}
	var active m.Record
	if grant.Entry.Source == quota.SourceRecoveryCancel {
		// The replacement generation has its own Owner grant and may precede publication of a normal wallet binding.
		active, _, e = tx.MPCConfigs().ActiveSource(ctx, ref)
	} else {
		active, _, e = n.s.currentSource(ctx, tx, ref)
	}
	if e != nil {
		return m.Descriptor{}, grant, e
	}
	d, e := signDescriptor(active.Descriptor, receipt)
	if e != nil {
		return m.Descriptor{}, grant, e
	}
	return d, grant, nil
}

func (n *TaskParticipant) authorizeSign(ctx context.Context, tx storage.TxPorts, d m.Descriptor) error {
	if n.s.d.Role == core.RolePolicy {
		if e := tx.AuthorityStateRecoveryGuard().CheckSigning(ctx, core.RolePolicy); e != nil {
			return e
		}
	}
	want, grant, e := n.rebuiltSign(ctx, tx, d.Scope.Operation.RequestID)
	if e != nil || want != d {
		if e != nil {
			return e
		}
		return core.ErrScopeMismatch
	}
	ref := core.WalletRef{InstanceID: n.s.d.Instance, WalletID: d.Scope.WalletID}
	if grant.Entry.Source == quota.SourceRecoveryCancel {
		v, e := tx.DeviceRecovery().Cancellation(ctx, ref, grant.Entry.ID)
		if e != nil {
			return e
		}
		_, _, cfg, e := n.recoveryGeneration(ctx, tx, ref)
		if e != nil || cfg != v.Batch.Config {
			return core.ErrAuthorizationDenied
		}
		if e = n.verifyCancellation(ctx, tx, v.Batch, v.Proof); e != nil {
			return e
		}
		if _, e = n.checkedCancelPlan(v, grant); e != nil {
			return e
		}
		if n.s.d.Role == core.RolePolicy {
			row, e := tx.Quota().Get(ctx, grant.Entry.Ref)
			if e != nil {
				return e
			}
			if row.State != quota.Reserved && row.State != quota.Exposed {
				return core.ErrInvalidTransition
			}
			if e = tx.Quota().Verify(ctx, grant.Entry.Ref); e != nil {
				return e
			}
		}
		return d.ValidateAt(identity.MessageTime(n.s.d.Now().UnixMilli()))
	}
	// checkLocalPlan reconstructs the proof using the current SigningPolicy and
	// active config, then matches the config and binding to this receipt.
	if n.s.d.Role == core.RoleLocal {
		if e = n.checkLocalPlan(ctx, tx, d, grant); e != nil {
			return e
		}
		return d.ValidateAt(identity.MessageTime(n.s.d.Now().UnixMilli()))
	}
	fields, e := n.s.SigningPolicy(ctx, tx, ref, grant.Config)
	if e != nil {
		return e
	}
	if fields.Agent.Key != grant.Agent.Key || fields.Agent.AgentID != grant.Agent.AgentID || fields.Agent.BindingVersion != grant.Agent.BindingVersion || fields.Agent.CredentialVersion != grant.Agent.CredentialVersion {
		return core.ErrAuthorizationDenied
	}
	manifest, e := policy.NewManifest(fields)
	if e != nil {
		return e
	}
	hash, e := n.s.d.Policies.HashManifest(manifest)
	if e != nil || hash != grant.Entry.PolicyHash {
		return core.ErrAuthorizationDenied
	}
	entry, e := tx.Quota().Get(ctx, grant.Entry.Ref)
	if e != nil {
		return e
	}
	if entry.ID != grant.Entry.ID || entry.Plan.Hash != grant.Entry.Plan.Hash || entry.Slot.Nonce != grant.Entry.Slot.Nonce || entry.ProofHash != grant.Entry.ProofHash {
		return core.ErrScopeMismatch
	}
	switch entry.State {
	case quota.Reserved:
		if !quota.SameReservation(entry, grant.Entry) || !n.s.d.Now().Before(entry.ValidUntil) {
			return core.ErrAuthorizationDenied
		}
		if e = tx.Quota().Verify(ctx, grant.Entry.Ref); e != nil {
			return e
		}
	case quota.Exposed:
		record, e := tx.Quota().Exposure(ctx, grant.Entry.Ref)
		if e != nil {
			return e
		}
		q := record.Exposure.Receipt.Request
		if q.MPC == nil || q.MPC.SessionID != d.Scope.SessionID || q.PlanHash != grant.Entry.Plan.Hash || q.ReservationID != grant.Entry.ID || q.MPC.Hash == [32]byte{} {
			return core.ErrAuthorizationDenied
		}
		if q.MPC.ActiveConfigID != d.Scope.Operation.ActiveConfigID {
			return core.ErrAuthorizationDenied
		}
	default:
		return core.ErrAuthorizationDenied
	}
	w, e := tx.Wallets().Get(ctx, ref)
	if e != nil || w.Mode != core.WalletMPC2of2 || w.State != core.WalletActive {
		return core.ErrAuthorizationDenied
	}
	return d.ValidateAt(identity.MessageTime(n.s.d.Now().UnixMilli()))
}

func (n *TaskParticipant) checkLocalPlan(ctx context.Context, tx storage.TxPorts, d m.Descriptor, grant SignAuthorization) error {
	ref := job.JobRef{Environment: n.s.d.Environment, Wallet: core.WalletRef{InstanceID: n.s.d.Instance, WalletID: d.Scope.WalletID}, RequestID: d.Scope.Operation.RequestID}
	proof, e := n.s.localSigningProof(ctx, tx, ref)
	if e != nil {
		return e
	}
	if proof.Config != grant.Config || proof.Binding != grant.Binding {
		return core.ErrScopeMismatch
	}
	body, e := n.s.d.Confirmations.DecodeConfirmation(proof.Confirmation)
	if e != nil {
		return e
	}
	hash, e := n.s.d.Plans.HashPlan(body.Plan)
	if e != nil || identity.MessageDigest(hash) != d.Scope.Operation.PlanHash {
		return core.ErrScopeMismatch
	}
	nonce, e := body.Plan.Parameters().Nonce.Uint64()
	if e != nil || nonce != grant.Entry.Slot.Nonce || identity.ProofDigest(identity.DomainAgentRequest, proof.ConfirmationProof) != grant.Entry.ProofHash {
		return core.ErrScopeMismatch
	}
	return nil
}

func (n *TaskParticipant) SignParameters(ctx context.Context, d m.Descriptor) (mpc.SignParameters, error) {
	return n.signParameters(ctx, d, true)
}

// Admission and the final Gate check the current on-chain balance. After
// exposure, delivery verifies the same plan, signer and signature; a later
// RPC outage or balance change must not discard an already produced result.
func (n *TaskParticipant) signParameters(ctx context.Context, d m.Descriptor, admission bool) (mpc.SignParameters, error) {
	var plan evm.TransactionPlan
	var grant SignAuthorization
	err := n.s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		if e := n.authorizeSign(tx.Context(), tx, d); e != nil {
			return e
		}
		var e error
		plan, grant, e = n.signPlan(tx.Context(), tx, d)
		return e
	})
	if err != nil {
		return mpc.SignParameters{}, err
	}
	if n.s.d.SigningDigest == nil || n.s.d.SpendPublic == nil {
		return mpc.SignParameters{}, core.ErrAuthorizationUnavailable
	}
	digest, e := n.s.d.SigningDigest(ctx, plan)
	if e != nil {
		return mpc.SignParameters{}, e
	}
	path, e := wallet.ParseDerivationPath(plan.Header().Binding.DerivationPath)
	if e != nil {
		return mpc.SignParameters{}, e
	}
	var config identity.MessageDigest
	if _, e = hex.Decode(config[:], []byte(d.Scope.Operation.ActiveConfigID)); e != nil || config != grant.Config {
		return mpc.SignParameters{}, core.ErrScopeMismatch
	}
	pub, e := n.s.d.SpendPublic(ctx, core.WalletRef{InstanceID: n.s.d.Instance, WalletID: d.Scope.WalletID}, config, path)
	if e != nil {
		return mpc.SignParameters{}, e
	}
	if grant.Entry.Source == quota.SourceRecoveryCancel {
		if n.s.d.CheckCancellation == nil {
			return mpc.SignParameters{}, core.ErrAuthorizationUnavailable
		}
		if e = n.s.d.CheckCancellation(ctx, plan, pub, admission && n.s.d.Role == core.RolePolicy); e != nil {
			return mpc.SignParameters{}, e
		}
	}
	input := signing.ApprovedSigningInput{
		Root:                     wallet.RootKeyBinding{Ref: core.WalletRef{InstanceID: d.Local.Device.Instance, WalletID: d.Scope.WalletID}, KeyRef: d.Scope.KeyRef},
		BackendID:                wallet.MPCBackendID,
		RequestID:                d.Scope.Operation.RequestID,
		PlanHash:                 [32]byte(d.Scope.Operation.PlanHash),
		SigningDigest:            digest,
		DerivationPath:           path,
		ChainID:                  plan.Header().Binding.Selection.Chain.Reference,
		AuthorizationKind:        d.Scope.Operation.AuthorizationKind,
		RequestProofHash:         [32]byte(d.Scope.Operation.RequestProofHash),
		AuthorizationReceiptHash: [32]byte(d.Scope.Operation.AuthorizationReceiptHash),
		ReservationID:            grant.Entry.ID,
		ActiveConfigID:           d.Scope.Operation.ActiveConfigID,
	}
	if input.ValidateMPC() != nil {
		return mpc.SignParameters{}, core.ErrSigningInputMismatch
	}
	return mpc.SignParameters{Input: input, Prefix: evm.MPCAllocationPrefix(), PublicKey: pub, RootIdentityHash: plan.Header().Binding.RootIdentityHash}, nil
}

func (n *TaskParticipant) signPlan(ctx context.Context, tx storage.TxPorts, d m.Descriptor) (evm.TransactionPlan, SignAuthorization, error) {
	var grant SignAuthorization
	receipt, e := n.signReceipt(ctx, tx, d.Scope.Operation.RequestID)
	if e != nil {
		return evm.TransactionPlan{}, grant, e
	}
	if json.Unmarshal(receipt.Body.Payload, &grant) != nil {
		return evm.TransactionPlan{}, grant, core.ErrInvalidMessageEncoding
	}
	if grant.Entry.Source == quota.SourceRecoveryCancel {
		v, e := tx.DeviceRecovery().Cancellation(ctx, core.WalletRef{InstanceID: n.s.d.Instance, WalletID: d.Scope.WalletID}, grant.Entry.ID)
		if e != nil {
			return evm.TransactionPlan{}, grant, e
		}
		plan, e := n.checkedCancelPlan(v, grant)
		return plan, grant, e
	}
	var plan evm.TransactionPlan
	if n.s.d.Role == core.RoleLocal {
		// SignParameters has already authenticated the local confirmation in this
		// transaction. Resolve its committed plan without reconstructing the proofs again.
		ref := job.JobRef{Environment: n.s.d.Environment, Wallet: core.WalletRef{InstanceID: n.s.d.Instance, WalletID: d.Scope.WalletID}, RequestID: d.Scope.Operation.RequestID}
		var stored [32]byte
		plan, stored, e = storage.LocalSignPlan(ctx, tx, ref)
		if e != nil {
			return evm.TransactionPlan{}, grant, e
		}
		if stored != d.Scope.Operation.PlanHash {
			return evm.TransactionPlan{}, grant, core.ErrScopeMismatch
		}
	} else {
		var proof SigningProof
		if json.Unmarshal(signingProofFrom(ctx), &proof) != nil || len(proof.Confirmation) == 0 {
			return evm.TransactionPlan{}, grant, core.ErrAuthorizationDenied
		}
		if proof.Config != grant.Config {
			return evm.TransactionPlan{}, grant, core.ErrScopeMismatch
		}
		body, e := n.s.d.Confirmations.DecodeConfirmation(proof.Confirmation)
		if e != nil {
			return evm.TransactionPlan{}, grant, e
		}
		plan = body.Plan
	}
	hash, e := n.s.d.Plans.HashPlan(plan)
	if e != nil || identity.MessageDigest(hash) != d.Scope.Operation.PlanHash {
		return evm.TransactionPlan{}, grant, core.ErrScopeMismatch
	}
	nonce, e := plan.Parameters().Nonce.Uint64()
	if e != nil || nonce != grant.Entry.Slot.Nonce {
		return evm.TransactionPlan{}, grant, core.ErrScopeMismatch
	}
	return plan, grant, nil
}

func (n *TaskParticipant) AcceptSignature(ctx context.Context, d m.Descriptor, result signing.SignatureResult) error {
	if n == nil || ctx == nil || n.s.d.VerifySignature == nil || result.ValidateMPCFor(result.Input) != nil || result.Input.RequestID != d.Scope.Operation.RequestID || result.Input.PlanHash != [32]byte(d.Scope.Operation.PlanHash) || result.Input.Root.Ref.WalletID != d.Scope.WalletID {
		return core.ErrSigningInputMismatch
	}
	if e := n.s.d.VerifySignature(ctx, result.Input.SigningDigest, result.PublicKey, result.Signature); e != nil {
		return e
	}
	trusted, e := n.signParameters(ctx, d, false)
	if e != nil {
		return e
	}
	if result.Input != trusted.Input || result.PublicKey != trusted.PublicKey {
		return core.ErrSigningInputMismatch
	}
	checkpoint := signing.SignatureCheckpoint{Wallet: core.WalletRef{InstanceID: n.s.d.Instance, WalletID: d.Scope.WalletID}, RequestID: d.Scope.Operation.RequestID, SessionID: d.Scope.SessionID, PlanHash: result.Input.PlanHash, SigningDigest: result.Input.SigningDigest, PublicKey: result.PublicKey, Signature: result.Signature}
	defer func() {
		clear(checkpoint.Signature[:])
		clear(checkpoint.PublicKey[:])
		clear(result.Signature[:])
		clear(result.PublicKey[:])
	}()
	if checkpoint.Validate() != nil {
		return core.ErrSigningInputMismatch
	}
	if n.s.d.Role == core.RolePolicy {
		return n.keepDelivery(ctx, d, checkpoint)
	}
	if n.s.d.SealSignature == nil {
		return errors.Join(core.ErrSigningUncertain, core.ErrAuthorizationUnavailable)
	}
	if e = n.s.d.SealSignature(ctx, checkpoint, d.Scope.KeyRef, d.Scope.Operation.ActiveConfigID); e != nil {
		return errors.Join(core.ErrSigningUncertain, e)
	}
	return nil
}

func (n *TaskParticipant) OpenSignature(ctx context.Context, ref core.WalletRef, request string) (signing.SignatureCheckpoint, error) {
	if n == nil || ctx == nil || n.s.d.Role != core.RoleLocal || n.s.d.OpenSignature == nil || ref.InstanceID != n.s.d.Instance || !core.ValidToken(request, core.MaxIdentifierBytes) {
		return signing.SignatureCheckpoint{}, core.ErrAuthorizationDenied
	}
	out, e := n.s.d.OpenSignature(ctx, ref, request)
	if e != nil {
		return signing.SignatureCheckpoint{}, e
	}
	if n.s.d.VerifySignature != nil {
		if e = n.s.d.VerifySignature(ctx, out.SigningDigest, out.PublicKey, out.Signature); e != nil {
			clear(out.Signature[:])
			return signing.SignatureCheckpoint{}, e
		}
	}
	return out, nil
}

// SignedPayload reads an existing A-side checkpoint without opening an MPC session.
func (n *TaskParticipant) SignedPayload(ctx context.Context, ref core.WalletRef, request string) (evm.SignedPayload, error) {
	if n == nil || n.s.d.Role != core.RoleLocal || n.s.d.OpenPayload == nil || ref.InstanceID != n.s.d.Instance || !core.ValidToken(request, core.MaxIdentifierBytes) {
		return evm.SignedPayload{}, core.ErrAuthorizationDenied
	}
	c, p, e := n.s.d.OpenPayload(ctx, ref, request)
	clear(c.Signature[:])
	return p, e
}

func (s *Sessions) CheckResultLease(tx storage.TxPorts, ref core.WalletRef, config identity.MessageDigest) error {
	if s == nil || s.d.Role != core.RoleLocal || s.d.CheckConfigLease == nil {
		return core.ErrAuthorizationDenied
	}
	return s.d.CheckConfigLease(tx, ref, config)
}
