package management

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	replacementapp "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/replacement"
	audit "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/audit"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/management"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	variant "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/replacement"
	secret "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	signing "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/signing"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	evmports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/evm"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"time"
)

func (s *Service) authenticateProof(ctx context.Context, p variant.Proof, action identity.APIAction, ref job.JobRef, hash identity.MessageDigest) (identity.PrincipalContext, error) {
	if p.Validate() != nil || ref.Environment != s.d.Environment || ref.Wallet.InstanceID != s.d.Instance {
		return nil, core.ErrInvalidArgument
	}
	resource := identity.MessageResource{Kind: identity.ResourceWallet, InstanceID: ref.Wallet.InstanceID, WalletID: ref.Wallet.WalletID}
	if p.Agent != nil {
		return s.agent(ctx, *p.Agent, action, resource, hash)
	}
	rule, ok := action.Permission()
	h := p.Header()
	if !ok || rule.Principal != identity.PrincipalOwner || h.BodyType != rule.BodyType || h.BodyHash != hash || h.Environment != ref.Environment || h.Resource != resource {
		return nil, core.ErrAuthenticationFailed
	}
	principal, e := s.d.Auth.VerifyOwnerCommand(ctx, *p.Owner)
	if e != nil {
		return nil, e
	}
	if e = s.d.Authorize.Authorize(ctx, principal, action, resource); e != nil {
		return nil, e
	}
	return principal, nil
}
func (s *Service) variantService(ctx context.Context, ref job.JobRef) (*replacementapp.Service, error) {
	var plan evm.TransactionPlan
	e := s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		p, e := tx.Transactions().GetPrepared(tx.Context(), ref)
		if e == nil {
			plan = p.Plan
			return nil
		}
		if !errors.Is(e, core.ErrNotFound) {
			return e
		}
		r, e := tx.Replacements().Get(tx.Context(), ref)
		if e != nil {
			return e
		}
		plan = r.Plan
		return nil
	})
	if e != nil {
		return nil, e
	}
	service := s.d.Replacements[plan.Header().Binding.Selection]
	if service == nil {
		return nil, core.ErrAuthorizationUnavailable
	}
	return service, nil
}

// Publication and delivery of B's exposure receipt are independent. A request
// arriving between them can fetch the already signed evidence from B.
func (s *Service) syncVariantExposure(ctx context.Context, ref job.JobRef) error {
	var missing bool
	err := s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		w, e := tx.Wallets().Get(c, ref.Wallet)
		if e != nil || w.Mode != core.WalletMPC2of2 {
			return e
		}
		_, e = tx.Peering().Get(c, s.d.Instance, peering.ExposureMirror, ref.RequestID)
		if !errors.Is(e, core.ErrNotFound) {
			return e
		}
		_, e = tx.MPCSessions().Commitment(c, ref.Wallet, ref.RequestID)
		if errors.Is(e, core.ErrNotFound) {
			return nil
		}
		missing = e == nil
		return e
	})
	if err != nil || !missing {
		return err
	}
	return s.TaskParticipant().MirrorExposure(ctx, ref)
}
func (s *Service) GrantRepair(ctx context.Context, b variant.Grant, proof identity.SignedOwnerCommand) (variant.GrantRecord, error) {
	if s == nil || ctx == nil || b.Validate() != nil {
		return variant.GrantRecord{}, core.ErrInvalidArgument
	}
	h, e := s.d.ReplacementCodec.HashGrant(b)
	if e != nil {
		return variant.GrantRecord{}, e
	}
	if _, e = s.authenticateProof(ctx, variant.Proof{Owner: &proof}, identity.ActionNonceRepairGrant, b.Source, h); e != nil {
		return variant.GrantRecord{}, e
	}
	if b.Kind == variant.Cancel {
		if e = s.syncVariantExposure(ctx, b.Source); e != nil {
			return variant.GrantRecord{}, e
		}
	}
	if e := s.enter(ctx); e != nil {
		return variant.GrantRecord{}, e
	}
	defer s.leave()
	service, e := s.variantService(ctx, b.Source)
	if e != nil {
		return variant.GrantRecord{}, e
	}
	return service.Grant(ctx, s.instance, b, proof)
}
func (s *Service) PrepareVariant(ctx context.Context, q variant.PrepareRequest) (evm.PrepareResult, error) {
	if s == nil || ctx == nil || q.Validate() != nil {
		return evm.PrepareResult{}, core.ErrInvalidArgument
	}
	action, e := variant.PrepareAction(q.Body.Kind, q.Proof.Principal())
	if e != nil {
		return evm.PrepareResult{}, e
	}
	h, e := s.d.ReplacementCodec.HashReplacement(q.Body)
	if e != nil {
		return evm.PrepareResult{}, e
	}
	if _, e = s.authenticateProof(ctx, q.Proof, action, q.Body.Source, h); e != nil {
		return evm.PrepareResult{}, e
	}
	if q.Body.Kind != variant.Fill {
		if e = s.syncVariantExposure(ctx, q.Body.Source); e != nil {
			return evm.PrepareResult{}, e
		}
	}
	if e := s.enter(ctx); e != nil {
		return evm.PrepareResult{}, e
	}
	defer s.leave()
	service, e := s.variantService(ctx, q.Body.Source)
	if e != nil {
		return evm.PrepareResult{}, e
	}
	r, e := service.Prepare(ctx, q)
	if e != nil {
		return evm.PrepareResult{}, e
	}
	plan, e := s.d.Plans.EncodePlan(r.Plan)
	if e != nil {
		return evm.PrepareResult{}, e
	}
	confirmation, e := s.d.Confirmations.EncodeConfirmation(evm.ConfirmBody{Ref: r.Ref, Plan: r.Plan, NonceGeneration: r.Slot.Generation, JobVersion: 2, ValidUntil: r.ValidUntil})
	if e != nil {
		return evm.PrepareResult{}, e
	}
	return evm.PrepareResult{RequestID: r.Ref.RequestID, State: job.JobState(r.State), Plan: plan, ConfirmationBody: confirmation}, nil
}
func (s *Service) ConfirmVariantOwner(ctx context.Context, q variant.ConfirmRequest) (evm.ConfirmationOutcome, []byte, error) {
	if s == nil || ctx == nil || q.Validate() != nil || q.Proof.Owner == nil {
		return evm.ConfirmationOutcome{}, nil, core.ErrInvalidArgument
	}
	if e := s.enter(ctx); e != nil {
		return evm.ConfirmationOutcome{}, nil, e
	}
	defer s.leave()
	return s.confirmVariant(ctx, q)
}
func (s *Service) confirmVariant(ctx context.Context, q variant.ConfirmRequest) (out evm.ConfirmationOutcome, authorization []byte, err error) {
	h, e := s.d.Confirmations.HashConfirmation(q.Body)
	if e != nil {
		return out, nil, e
	}
	principal, e := s.authenticateProof(ctx, q.Proof, variant.ConfirmAction(q.Proof.Principal()), q.Body.Ref, h)
	if e != nil {
		return out, nil, e
	}
	service, e := s.variantService(ctx, q.Body.Ref)
	if e != nil {
		return out, nil, e
	}
	r, e := service.Confirm(ctx, q)
	if e != nil {
		return out, nil, e
	}
	out.Variant = &evm.VariantOutcome{RequestID: r.Ref.RequestID, State: string(r.State), Version: uint64(r.Version), AnchorID: r.Anchor.RequestID, Generation: uint64(r.Slot.Generation), OwnsSlot: r.OwnsSlot, ConfirmationCommitted: true}
	if r.Plan.Header().Binding.BackendID == wallet.MPCBackendID {
		if q.Proof.Agent == nil {
			return out, nil, core.ErrAuthorizationDenied
		}
		var stop context.CancelFunc
		ctx, stop = evmports.UseSigningBudget(ctx)
		defer stop()
		node := s.TaskParticipant()
		authorization, out.AuthorizationState, e = node.ReserveSigning(ctx, r.Ref)
		if e == nil {
			if e = s.d.Authorize.Authorize(ctx, principal, identity.ActionTransactionConfirm, principal.Resource()); e != nil {
				return out, nil, e
			}
		}
		if out.AuthorizationState == "EXPOSED" {
			if _, x := node.PublishSign(ctx, r.Ref); x != nil {
				return out, authorization, x
			}
			out.Variant.State = "SIGNED"
			out.Variant.Version = 5
		}
		return out, authorization, e
	}
	var cert variant.Certificate
	if r.State == variant.Confirmed || r.State == variant.Authorized {
		cert, e = service.Reserve(ctx, s.instance, r.Ref)
	} else {
		e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
			var e error
			cert, e = tx.Replacements().Certificate(tx.Context(), r.Ref, "AUTHORIZATION")
			return e
		})
	}
	if e != nil {
		return out, nil, e
	}
	out.AuthorizationState = "RESERVED"
	authorization, e = s.d.ReplacementCodec.EncodeCertificate(cert)
	if e != nil {
		return out, nil, e
	}
	state, e := s.executeVariantSigning(ctx, service, r.Ref)
	if e == nil {
		readError := s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
			current, x := tx.Replacements().Get(tx.Context(), r.Ref)
			if x != nil {
				return x
			}
			out.Variant.Version = uint64(current.Version)
			return nil
		})
		if readError != nil {
			return out, authorization, readError
		}
	}
	if state != "" {
		out.Variant.State = state
	}
	if state == "SIGNED" || state == "SIGNATURE_UNKNOWN" {
		out.AuthorizationState = "EXPOSED"
	}
	return out, authorization, e
}
func (s *Service) AbortTransaction(ctx context.Context, q evm.AbortRequest) (any, error) {
	if s == nil || ctx == nil || q.Validate() != nil {
		return nil, core.ErrInvalidArgument
	}
	if e := s.enter(ctx); e != nil {
		return nil, e
	}
	locked := true
	defer func() {
		if locked {
			s.leave()
		}
	}()
	proof := variant.Proof{Agent: q.Agent, Owner: q.Owner}
	h, e := s.d.Aborts.HashAbort(q.Body)
	if e != nil {
		return nil, e
	}
	principal, e := s.authenticateProof(ctx, proof, variant.AbortAction(proof.Principal()), q.Body.Ref, h)
	if e != nil {
		return nil, e
	}
	var isVariant, closeExpired bool
	e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		prepared, e := tx.Transactions().GetPrepared(tx.Context(), q.Body.Ref)
		if e == nil && prepared.Job.Binding.BackendID == wallet.MPCBackendID && !prepared.ValidUntil.IsZero() && !s.d.Now().Before(prepared.ValidUntil) {
			j, e := tx.Transactions().GetJob(tx.Context(), q.Body.Ref)
			if e != nil {
				return e
			}
			if principal.PrincipalType() == identity.PrincipalAgent && !originalAgent(j, principal) {
				return core.ErrAuthorizationDenied
			}
			closeExpired = j.State == job.AgentConfirmed && j.Version == q.Body.JobVersion && j.Plan.Hash == q.Body.PlanHash && prepared.NonceGeneration == q.Body.Generation
		}
		if errors.Is(e, core.ErrNotFound) {
			_, e = tx.Replacements().Get(tx.Context(), q.Body.Ref)
			isVariant = e == nil
		}
		return e
	})
	if e != nil {
		return nil, e
	}
	if isVariant {
		service, e := s.variantService(ctx, q.Body.Ref)
		if e != nil {
			return nil, e
		}
		r, e := service.Abort(ctx, s.instance, variant.AbortRequest{Body: q.Body, Proof: proof})
		if e != nil {
			return nil, e
		}
		return r.Receipt(), nil
	}
	lease := s.instance
	if closeExpired {
		locked = false
		s.leave()
		if e = s.TaskParticipant().RecoverPayment(ctx, q.Body.Ref, [32]byte(q.Body.PlanHash), nil); e != nil {
			return nil, e
		}
	}
	return s.d.Quota.Abort(ctx, lease, s.d.Aborter, q)
}
func artifactKey(ref job.JobRef, attempt string, plan [32]byte) secret.SecretKey {
	h := sha256.Sum256([]byte("agent-wallet/raw-artifact/v1\x00" + ref.RequestID + "\x00" + attempt + "\x00" + hex.EncodeToString(plan[:])))
	return secret.SecretKey{Scope: secret.SecretScope{Kind: secret.ScopeWallet, InstanceID: ref.Wallet.InstanceID, WalletID: ref.Wallet.WalletID}, Type: secret.SecretRawTransaction, LogicalKey: "raw-" + hex.EncodeToString(h[:])}
}
func (s *Service) artifactAAD(ctx context.Context, tx storage.TxPorts, ref job.JobRef, k secret.SecretKey) (secret.SecretAAD, error) {
	root, e := tx.LocalHD().GetRoot(ctx, ref.Wallet)
	if e != nil {
		return secret.SecretAAD{}, e
	}
	return secret.SecretAAD{Secret: k, Environment: ref.Environment, NodeRole: core.RoleLocal, KeyRef: root.Creation.Binding.KeyRef, DataKeyVersion: root.DataKeyVersion, EnvelopeVersion: secret.EnvelopeV1}, nil
}
func (s *Service) variantSigned(ctx context.Context, tx storage.TxPorts, r variant.Record) (audit.SignedEvent, error) {
	v, e := s.readFact(ctx, tx, audit.Chain{Environment: r.Ref.Environment, Wallet: r.Ref.Wallet, Actor: core.RoleLocal}, model.Event("variant-signed-", core.OperationID(r.Ref.RequestID)))
	if e == nil && (v.Event.Fact.Kind != audit.Signed || v.Event.Fact.Version != 5) {
		return audit.SignedEvent{}, core.ErrStorageFailure
	}
	return v, e
}
func (s *Service) executeVariantSigning(ctx context.Context, service *replacementapp.Service, ref job.JobRef) (state string, err error) {
	var r variant.Record
	var marker audit.SignedEvent
	e := s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		var e error
		r, e = tx.Replacements().Get(tx.Context(), ref)
		if e != nil {
			return e
		}
		marker, e = s.variantSigned(tx.Context(), tx, r)
		if errors.Is(e, core.ErrNotFound) {
			return nil
		}
		return e
	})
	if e != nil {
		return "", e
	}
	if marker.Event.EventID != "" {
		return "SIGNED", nil
	}
	if r.State != variant.Authorized {
		return "SIGNATURE_UNKNOWN", core.ErrSigningUncertain
	}
	lease, ok := s.wallets[ref.Wallet]
	if !ok {
		return "NOT_SIGNED", core.ErrWalletLocked
	}
	handle, e := s.d.WalletKeys.Open(ctx, ref.Wallet, lease)
	if e != nil {
		return "NOT_SIGNED", e
	}
	defer handle.Destroy()
	key, e := handle.Derive(secret.PurposeRawTransaction)
	if e != nil {
		return "NOT_SIGNED", e
	}
	key.Destroy()
	<-key.Cleared()
	approved, e := service.Resolve(ctx, signing.SigningReference{Wallet: ref.Wallet, RequestID: ref.RequestID})
	if e != nil {
		return "NOT_SIGNED", e
	}
	signer, e := s.d.VariantSigners(s.instance, service)
	if e != nil {
		return "NOT_SIGNED", e
	}
	digest := sha256.Sum256([]byte("agent-wallet/variant-attempt/v1\x00" + string(ref.Wallet.InstanceID) + "\x00" + string(ref.Wallet.WalletID) + "\x00" + ref.RequestID))
	attempt := "variant-sign-" + hex.EncodeToString(digest[:])
	sig, e := signer.SignApprovedPlan(ctx, signing.LocalHDSigningRequest{Input: approved.Input, Lease: lease, SigningAttemptID: attempt})
	if e != nil {
		var gated bool
		_ = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
			_, x := tx.Replacements().Certificate(tx.Context(), ref, "EXPOSURE")
			gated = x == nil
			return nil
		})
		if !gated && !errors.Is(e, core.ErrSigningUncertain) && !errors.Is(e, core.ErrCommitUnknown) {
			return "NOT_SIGNED", e
		}
		return "SIGNATURE_UNKNOWN", core.ErrSigningUncertain
	}
	defer func() {
		if recover() != nil {
			err = core.ErrSigningUncertain
		}
		if err != nil {
			state = "SIGNATURE_UNKNOWN"
			err = core.ErrSigningUncertain
			cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = s.d.Store.WithinTransaction(cleanup, func(tx storage.TxPorts) error {
				v, e := tx.Replacements().Get(tx.Context(), ref)
				if e != nil {
					return e
				}
				_, e = s.variantSigned(tx.Context(), tx, v)
				if e == nil {
					state = "SIGNED"
					err = nil
				}
				return nil
			})
		}
	}()
	txsig, e := s.d.Signatures.AdaptSignature(ctx, r.Plan, sig)
	if e != nil {
		return "", e
	}
	assembled, e := s.d.Assembler.Assemble(ctx, r.Plan, txsig)
	if e != nil {
		return "", e
	}
	payload, e := s.d.Payloads.BuildSignedPayload(ctx, r.Plan, assembled)
	if e != nil {
		return "", e
	}
	raw, e := payload.RawSignedBytes()
	if e != nil {
		return "", e
	}
	defer clear(raw)
	encoded := make([]byte, 99+len(raw))
	encoded[0] = 1
	copy(encoded[1:34], sig.PublicKey[:])
	copy(encoded[34:99], sig.Signature[:])
	copy(encoded[99:], raw)
	plain, e := secret.NewSecretBytes(encoded)
	clear(encoded)
	if e != nil {
		return "", e
	}
	defer func() { plain.Destroy(); <-plain.Cleared() }()
	k := artifactKey(ref, attempt, r.PlanHash)
	var aad secret.SecretAAD
	e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		var e error
		aad, e = s.artifactAAD(tx.Context(), tx, ref, k)
		return e
	})
	if e != nil {
		return "", e
	}
	envelope, e := s.d.Cipher.Encrypt(ctx, plain, aad, handle)
	if e != nil {
		return "", e
	}
	ss, e := s.begin(ctx)
	if e != nil {
		return "", e
	}
	defer ss.close()
	rawHash := sha256.Sum256(raw)
	txHash, e := payload.ExpectedTxHash().Bytes32()
	if e != nil {
		return "", e
	}
	e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		current, e := tx.Replacements().Get(c, ref)
		if e != nil {
			return e
		}
		if current.State != variant.Exposed || current.PlanHash != r.PlanHash {
			return core.ErrSigningUncertain
		}
		cert, e := tx.Replacements().Certificate(c, ref, "EXPOSURE")
		if e != nil {
			return e
		}
		if cert.Body.AttemptID != attempt {
			return core.ErrSigningUncertain
		}
		if e = tx.Quota().Verify(c, ref); e != nil {
			return e
		}
		w, e := tx.Wallets().Get(c, ref.Wallet)
		if e != nil {
			return e
		}
		if w.State != approved.Wallet.State || w.Version != approved.Wallet.Version {
			return core.ErrVersionConflict
		}
		if current.Request.Proof.Agent != nil {
			a, e := tx.Identity().GetActiveAgent(c, ref.Wallet)
			if e != nil {
				return e
			}
			h := current.Request.Proof.Header()
			if a.Ref.AgentID != current.Request.Proof.Agent.Message.AgentID || a.Key.KeyID != h.KeyID || uint64(a.Ref.CredentialVersion) != uint64(h.CredentialVersion) {
				return core.ErrAuthenticationFailed
			}
		} else {
			owner, e := tx.Identity().GetActiveOwner(c, ref.Wallet.InstanceID)
			if e != nil {
				return e
			}
			if uint64(owner.Ref.CredentialVersion) != uint64(current.Request.Proof.Header().CredentialVersion) {
				return core.ErrAuthenticationFailed
			}
		}
		if _, e = tx.Secrets().Put(c, k, nil, envelope); e != nil {
			return e
		}
		if e = (transactionRecorder{s, ss}).record(c, tx, ref, model.Event("variant-signed-", core.OperationID(ref.RequestID)), audit.Signed, 5, rawHash); e != nil {
			return e
		}
		return s.fact(c, tx, ss, ref.Wallet, model.Event("mgmt-txhash-", core.OperationID(ref.RequestID)), audit.SignedPayloadStored, 5, txHash)
	})
	if e != nil {
		return "", e
	}
	return "SIGNED", nil
}
