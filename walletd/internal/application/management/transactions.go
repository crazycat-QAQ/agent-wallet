package management

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	transactionapp "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/transaction"
	audit "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/audit"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/management"
	outbox "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/outbox"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/policy"
	quota "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	variant "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/replacement"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	evmports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/evm"
	op "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/operations"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

func (s *Service) Prepare(ctx context.Context, intent evm.TransactionIntent, proof identity.SignedAgentRequest) (out evm.PrepareResult, err error) {
	if s == nil || ctx == nil || intent.Validate() != nil {
		return out, core.ErrInvalidArgument
	}
	if e := s.enter(ctx); e != nil {
		return out, e
	}
	locked := true
	defer func() {
		if locked {
			s.leave()
		}
	}()
	scope := intent.Scope()
	h, e := s.d.Intents.HashIntent(intent)
	if e != nil {
		return out, e
	}
	resource := identity.MessageResource{Kind: identity.ResourceWallet, InstanceID: scope.From.Wallet.InstanceID, WalletID: scope.From.Wallet.WalletID}
	p, e := s.agent(ctx, proof, identity.ActionTransactionPrepare, resource, h)
	if e != nil {
		return out, e
	}
	prepare := s.d.Preparers[scope.Selection]
	if prepare == nil {
		return out, core.ErrAuthorizationUnavailable
	}
	ss, e := s.begin(ctx)
	if e != nil {
		return out, e
	}
	defer ss.close()
	s.leave()
	locked = false
	checkWallet := func(c context.Context, mpc bool) error { return s.walletLeases(c, scope.From.Wallet, mpc).Blocker() }
	r, e := prepare.PrepareRecorded(ctx, transactionapp.PrepareRequest{Intent: intent, Proof: proof, CheckWallet: checkWallet, PolicyFees: s.preparePolicyFees}, transactionRecorder{s, ss})
	if e != nil {
		return out, e
	}
	out.RequestID = r.Job.Ref.RequestID
	if quote := r.Plan.Parameters().Quote; quote != (evm.FeeQuote{}) {
		out.FeeQuote = &quote
		out.PlanHash = hex.EncodeToString(r.Job.Plan.Hash[:])
	}
	out.Plan, e = s.d.Plans.EncodePlan(r.Plan)
	if e != nil {
		return evm.PrepareResult{}, e
	}
	out.ConfirmationBody, e = s.d.Confirmations.EncodeConfirmation(evm.ConfirmBody{Ref: r.Job.Ref, Plan: r.Plan, NonceGeneration: r.NonceGeneration, JobVersion: r.Job.Version, ValidUntil: r.ValidUntil})
	if e != nil {
		return evm.PrepareResult{}, e
	}
	e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		current, e := tx.Transactions().GetJob(tx.Context(), r.Job.Ref)
		if e != nil {
			return e
		}
		out.State = current.State
		return transactionRecorder{s, ss}.check(tx.Context(), tx, r.Job.Ref, model.Event("agent-prepare-", r.Operation.OperationID), audit.Prepared, r.Job.Version, [32]byte(r.Job.Plan.Hash))
	})
	if e != nil {
		return evm.PrepareResult{}, e
	}
	if e = s.d.Authorize.Authorize(ctx, p, identity.ActionTransactionPrepare, resource); e != nil {
		return evm.PrepareResult{}, e
	}
	return out, nil
}

// Read the same verified Local manifest or fresh MPC policy mirror as wallet discovery.
func (s *Service) preparePolicyFees(c context.Context, tx storage.TxPorts, intent evm.TransactionIntent, proof identity.SignedAgentRequest) (evm.EIP1559FeeBounds, error) {
	var empty evm.EIP1559FeeBounds
	scope := intent.Scope()
	ref := scope.From.Wallet
	wallet, err := tx.Wallets().Get(c, ref)
	if err != nil {
		return empty, err
	}
	var f policy.ManifestFields
	if wallet.Mode == core.WalletMPC2of2 {
		f, err = s.d.Pairings.DiscoveryPolicy(c, tx, ref, proof.Message.Header.KeyID)
	} else {
		agent, e := tx.Identity().GetActiveAgent(c, ref)
		if e != nil {
			return empty, e
		}
		f, err = s.localAgentPolicy(c, tx, ref, agent)
	}
	if err != nil {
		return empty, err
	}
	now := identity.MessageTime(s.d.Now().UnixMilli())
	if f.Agent.Status != identity.CredentialActive || f.Agent.Key.KeyID != proof.Message.Header.KeyID ||
		core.StateVersion(f.Agent.CredentialVersion) != proof.Message.Header.CredentialVersion ||
		f.Agent.AgentID != proof.Message.AgentID || now < f.NotBefore || now >= f.ExpiresAt {
		return empty, core.ErrAuthorizationDenied
	}
	for _, rule := range f.Rules.EVM {
		if rule.Selection == scope.Selection && rule.FeeContract == scope.FeeContract {
			if intent.OperationKind() == evm.ERC20Transfer {
				token, err := intent.Token()
				if err != nil {
					return empty, err
				}
				transfer := token.Fields()
				for _, t := range rule.Tokens {
					if t.Contract == transfer.TokenContract && quota.Compare(transfer.Amount, t.Amount.PerTransaction) > 0 {
						amount, _ := transfer.Amount.Decimal()
						limit, _ := t.Amount.PerTransaction.Decimal()
						return empty, &evm.LimitError{Code: evm.ErrTokenAmountLimit, Required: amount, Limit: limit}
					}
				}
			}
			return rule.Fees, nil
		}
	}
	return empty, core.ErrAuthorizationDenied
}

// A nonzero confirmation outcome with err means CONFIRM committed but Reserve
// did not return a known authorization. Retry the original confirmation only.
func (s *Service) Confirm(ctx context.Context, q evm.ConfirmRequest) (evm.ConfirmationOutcome, []byte, error) {
	return s.confirm(ctx, q, false)
}

// AcceptMPC returns after the confirmation and its worker marker have committed.
func (s *Service) AcceptMPC(ctx context.Context, q evm.ConfirmRequest) error {
	_, _, err := s.confirm(ctx, q, true)
	return err
}

func (s *Service) confirm(ctx context.Context, q evm.ConfirmRequest, asyncMPC bool) (out evm.ConfirmationOutcome, authorization []byte, err error) {
	if s == nil || ctx == nil || q.Validate() != nil {
		return out, nil, core.ErrInvalidArgument
	}
	if e := s.enter(ctx); e != nil {
		return out, nil, e
	}
	locked := true
	defer func() {
		if locked {
			s.leave()
		}
	}()
	h, e := s.d.Confirmations.HashConfirmation(q.Body)
	if e != nil {
		return out, nil, e
	}
	ref := q.Body.Ref
	resource := identity.MessageResource{Kind: identity.ResourceWallet, InstanceID: ref.Wallet.InstanceID, WalletID: ref.Wallet.WalletID}
	p, e := s.agent(ctx, q.Proof, identity.ActionTransactionConfirm, resource, h)
	if e != nil {
		return out, nil, e
	}
	if ref.Environment != s.d.Environment || s.d.Preparers[q.Body.Plan.Header().Binding.Selection] == nil {
		return out, nil, core.ErrAuthorizationUnavailable
	}
	op.Event(ctx, op.Confirm, op.Started, ref.RequestID)
	defer func() {
		outcome := op.Succeeded
		if errors.Is(err, core.ErrResourceLimited) {
			outcome = op.Limited
		} else if err != nil {
			outcome = op.Failed
		}
		op.Event(ctx, op.Confirm, outcome, ref.RequestID)
	}()
	release, e := op.Enter(ctx, op.Wallet, string(ref.Wallet.WalletID))
	if e != nil {
		return out, nil, e
	}
	defer release()
	isVariant := false
	e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		prepared, e := tx.Transactions().GetPrepared(tx.Context(), ref)
		if e == nil && asyncMPC && prepared.Job.Binding.BackendID == wallet.MPCBackendID && s.d.Pairings != nil {
			current, err := tx.Transactions().GetJob(tx.Context(), ref)
			if err != nil {
				return err
			}
			if !originalAgent(current, p) {
				return core.ErrAuthorizationDenied
			}
			if current.State == job.Prepared {
				return s.d.Pairings.CheckAsyncPlan(tx.Context(), tx, ref.Wallet, prepared.Plan)
			}
		}
		if errors.Is(e, core.ErrNotFound) {
			_, e = tx.Replacements().Get(tx.Context(), ref)
			isVariant = e == nil
		}
		return e
	})
	if e != nil {
		return out, nil, e
	}
	if asyncMPC && (isVariant || q.Body.Plan.Header().Binding.BackendID != wallet.MPCBackendID) {
		return out, nil, core.ErrScopeMismatch
	}
	if asyncMPC && (!s.d.AsyncMPCWorker || s.d.Pairings == nil) {
		return out, nil, core.ErrAuthorizationUnavailable
	}
	if isVariant {
		if q.Body.Plan.Header().Binding.BackendID == wallet.MPCBackendID {
			locked = false
			s.leave()
		}
		return s.confirmVariant(ctx, variant.ConfirmRequest{Body: q.Body, Proof: variant.Proof{Agent: &q.Proof}})
	}
	ss, e := s.begin(ctx)
	if e != nil {
		return out, nil, e
	}
	defer ss.close()
	confirm := s.d.Confirmer.ConfirmRecorded
	if asyncMPC {
		confirm = s.d.Confirmer.ConfirmAsyncMPC
	}
	out, e = confirm(ctx, q, transactionRecorder{s, ss})
	if e != nil {
		return evm.ConfirmationOutcome{}, nil, e
	}
	e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		return transactionRecorder{s, ss}.check(tx.Context(), tx, ref, model.Event("agent-confirm-", out.Receipt.Operation.OperationID), audit.Confirmed, 3, [32]byte(out.Receipt.PlanHash))
	})
	if e != nil {
		return out, nil, e
	}
	if out.Job.Binding.BackendID == wallet.MPCBackendID && out.Job.State == job.AgentConfirmed && out.Job.ConfirmationProofHash != p.ProofHash() {
		var expired bool
		e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
			old, e := tx.Transactions().GetConfirmation(tx.Context(), ref)
			if e != nil {
				return e
			}
			expiry := old.Request.Proof.Message.Replay.Expiry
			saved, e := tx.Peering().Get(tx.Context(), s.d.Instance, peering.PaymentRecovery, peering.PaymentRecoveryID(ref.Wallet, ref.RequestID))
			if e == nil {
				var evidence peering.PaymentRecoveryEvidence
				if saved.Body.State != "RENEWED" || json.Unmarshal(saved.Body.Payload, &evidence) != nil {
					return core.ErrInvalidTransition
				}
				active, e := s.d.Identity.DecodeSignedAgentRequest(evidence.Proof)
				if e != nil {
					return e
				}
				expiry = active.Message.Replay.Expiry
			} else if !errors.Is(e, core.ErrNotFound) {
				return e
			}
			expired = s.d.Now().UnixMilli() >= int64(expiry)
			return nil
		})
		if e != nil {
			return out, nil, e
		}
		if expired {
			locked = false
			s.leave()
			if e = s.TaskParticipant().RecoverPayment(ctx, ref, [32]byte(out.Job.Plan.Hash), &q.Proof); e != nil {
				return out, nil, e
			}
		}
	}
	if asyncMPC {
		return out, nil, nil
	}
	if out.Job.Binding.BackendID == wallet.MPCBackendID {
		// The ordinary API timeout is shorter than ReserveSigning. Extend only
		// after this Agent and authoritative job are confirmed.
		var stop context.CancelFunc
		ctx, stop = evmports.UseSigningBudget(ctx)
		defer stop()
		// TLS callbacks and per-wallet operations each borrow the current lease.
		// Release the management guard before contacting the peer.
		if locked {
			locked = false
			s.leave()
		}
		if s.d.Pairings == nil {
			return out, nil, core.ErrAuthorizationUnavailable
		}
		var status string
		authorization, status, e = s.TaskParticipant().ReserveSigning(ctx, ref)
		if status != "" {
			out.AuthorizationState = status
		}
		if e != nil {
			return out, authorization, e
		}
		if e = s.d.Authorize.Authorize(ctx, p, identity.ActionTransactionConfirm, resource); e != nil {
			return out, authorization, e
		}
		if status == "EXPOSED" {
			j, err := s.TaskParticipant().PublishSign(ctx, ref)
			if err != nil {
				return out, nil, err
			}
			out.Job = j
		}
		if out.AuthorizationState == "" {
			out.AuthorizationState = "RESERVED"
		}
		return out, authorization, nil
	}
	var r quota.SignedAuthorization
	if out.Job.State == job.AgentConfirmed {
		r, e = s.d.Quota.Reserve(ctx, s.instance, ref)
	} else {
		e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
			var e error
			r, e = tx.Quota().Authorization(tx.Context(), ref)
			return e
		})
	}
	if e != nil {
		return out, nil, e
	}
	out.AuthorizationState = "RESERVED"
	if out.Job.Attempt.ID != "" {
		out.AuthorizationState = "EXPOSED"
	}
	authorization, e = s.d.Authorizations.EncodeSignedAuthorization(r)
	if e != nil {
		return out, nil, e
	}
	if e = s.d.Authorize.Authorize(ctx, p, identity.ActionTransactionConfirm, resource); e != nil {
		return evm.ConfirmationOutcome{}, nil, e
	}
	if s.d.EnableSigning {
		current, e := s.executeSigning(ctx, ref)
		if current.Ref.Validate() == nil {
			out.Job = current
		}
		if current.Attempt.ID != "" {
			out.AuthorizationState = "EXPOSED"
		}
		if e != nil {
			return out, nil, e
		}
	}
	return out, authorization, nil
}

type transactionRecorder struct {
	s  *Service
	ss sessions
}

func (r transactionRecorder) record(ctx context.Context, tx storage.TxPorts, ref job.JobRef, event model.EventRef, kind audit.Kind, version core.StateVersion, hash [32]byte) error {
	c := audit.Chain{Environment: ref.Environment, Wallet: ref.Wallet, Actor: core.RoleLocal}
	id := event.ID(ref.Wallet)
	if _, e := r.s.d.Audit.Append(ctx, tx, r.ss.a, audit.Request{Chain: c, EventID: id, Fact: audit.Fact{Kind: kind, SubjectID: ref.RequestID, Version: version, StateHash: hash}}); e != nil {
		return e
	}
	return tx.Outbox().Enqueue(ctx, c, id, []outbox.Destination{{ID: "local-events", Kind: outbox.CLI}}, r.s.d.Now())
}
func (r transactionRecorder) check(ctx context.Context, tx storage.TxPorts, ref job.JobRef, event model.EventRef, kind audit.Kind, version core.StateVersion, hash [32]byte) error {
	c := audit.Chain{Environment: ref.Environment, Wallet: ref.Wallet, Actor: core.RoleLocal}
	v, e := tx.Audits().Get(ctx, c, event.ID(ref.Wallet))
	if e != nil {
		return e
	}
	if v.Event.Fact != (audit.Fact{Kind: kind, SubjectID: ref.RequestID, Version: version, StateHash: hash}) {
		return core.ErrStorageFailure
	}
	return nil
}
func (r transactionRecorder) RecordPrepared(ctx context.Context, tx storage.TxPorts, v evm.PreparedRecord) error {
	return r.record(ctx, tx, v.Job.Ref, model.Event("agent-prepare-", v.Operation.OperationID), audit.Prepared, 2, [32]byte(v.Job.Plan.Hash))
}
func (r transactionRecorder) RecordConfirmation(ctx context.Context, tx storage.TxPorts, v evm.ConfirmationRecord) error {
	return r.record(ctx, tx, v.Job.Ref, model.Event("agent-confirm-", v.Operation.OperationID), audit.Confirmed, 3, [32]byte(v.Job.Plan.Hash))
}
