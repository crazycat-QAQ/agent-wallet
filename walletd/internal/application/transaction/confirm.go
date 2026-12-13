package transaction

import (
	"bytes"
	"context"
	"encoding/json"
	chain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	auth "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/auth"
	evmports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/evm"
	protocol "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"time"
)

type EVMConfirmDependencies struct {
	MPCTransactionAgent AgentResolver
	Store               storage.UnitOfWork
	Authenticate        auth.AgentAuthenticator
	Authorize           auth.APIAuthorizer
	Replay              auth.ReplayGuard
	Confirmations       evmports.ConfirmationCodec
	Intents             evmports.IntentCodec
	Plans               evmports.PlanCodec
	Native              evmports.NativeTransferCodec
	ERC20               evmports.ERC20TransferCodec
	Contract            evmports.TrustedContractCallCodec
	Signatures          protocol.IdentitySignatures
	Capabilities        chain.KeyCapabilities
	Now                 func() time.Time
}
type EVMConfirmer struct {
	d        EVMConfirmDependencies
	verifier storedPlanVerifier
	serial   chan struct{}
}

func NewEVMConfirmer(d EVMConfirmDependencies) (*EVMConfirmer, error) {
	if d.Store == nil || d.Authenticate == nil || d.Authorize == nil || d.Replay == nil || d.Confirmations == nil || d.Intents == nil || d.Plans == nil || d.Native == nil || d.ERC20 == nil || d.Contract == nil || d.Signatures == nil || d.Capabilities.Validate() != nil || d.Now == nil {
		return nil, core.ErrInvalidArgument
	}
	return &EVMConfirmer{d: d, verifier: storedPlanVerifier{d.Intents, d.Plans, d.Native, d.ERC20, d.Contract, d.Signatures, d.Capabilities}, serial: make(chan struct{}, 1)}, nil
}
func (s *EVMConfirmer) check(tx storage.TxPorts, q evm.ConfirmRequest, p identity.PrincipalContext, asyncMPC bool) (model.Job, error) {
	ctx := tx.Context()
	r, e := tx.Transactions().GetPrepared(ctx, q.Body.Ref)
	if e != nil {
		return model.Job{}, e
	}
	if p.PrincipalType() != identity.PrincipalAgent || p.PrincipalID() != r.Job.Agent.Credential.AgentID || p.CredentialVersion() != r.Job.Agent.Credential.CredentialVersion || p.BindingVersion() != r.Job.Agent.BindingVersion || p.KeyID() != r.Job.Agent.KeyID {
		return model.Job{}, core.ErrScopeMismatch
	}
	expected, e := s.d.Confirmations.EncodeConfirmation(evm.ConfirmBody{Ref: r.Job.Ref, Plan: r.Plan, NonceGeneration: r.NonceGeneration, JobVersion: r.Job.Version, ValidUntil: r.ValidUntil})
	if e != nil {
		return model.Job{}, e
	}
	actual, e := s.d.Confirmations.EncodeConfirmation(q.Body)
	if e != nil || !bytes.Equal(expected, actual) {
		return model.Job{}, core.ErrScopeMismatch
	}
	current, e := tx.Transactions().GetJob(ctx, r.Job.Ref)
	if e != nil {
		return model.Job{}, e
	}
	// Check the immutable execution mode before consuming a replay proof,
	// including the ReplayGuard's already-committed path.
	if current.State != model.Prepared && current.Binding.BackendID == wallet.MPCBackendID {
		queued, err := tx.Transactions().AsyncMPCConfirmation(ctx, current.Ref)
		if err != nil {
			return model.Job{}, err
		}
		if queued != asyncMPC {
			return model.Job{}, core.ErrIdempotencyConflict
		}
	}
	now := s.d.Now()
	if !core.ValidTime(now) {
		return model.Job{}, core.ErrInvalidArgument
	}
	if current.State == model.Cancelled || current.State == model.Expired || current.PlanState == model.PlanInvalidated || (current.State == model.Prepared || current.State == model.AgentConfirmed) && !r.ValidUntil.IsZero() && !now.Before(r.ValidUntil) {
		return model.Job{}, core.ErrInvalidTransition
	}
	instance, e := tx.Instances().Get(ctx, r.Job.Ref.Wallet.InstanceID)
	if e != nil {
		return model.Job{}, e
	}
	w, e := tx.Wallets().Get(ctx, r.Job.Ref.Wallet)
	if e != nil {
		return model.Job{}, e
	}
	if instance.NodeRole != core.RoleLocal || instance.Environment != r.Job.Ref.Environment || (w.Mode != core.WalletLocalHD && w.Mode != core.WalletMPC2of2) || w.State != core.WalletActive {
		return model.Job{}, core.ErrInvalidTransition
	}
	source, e := tx.Addresses().Get(ctx, r.Intent.Scope().From)
	if e != nil {
		return model.Job{}, e
	}
	credential, e := transactionAgent(ctx, tx, r.Job.Agent.Credential, r.Job.Binding.BackendID, s.d.MPCTransactionAgent)
	if e != nil {
		return model.Job{}, e
	}
	if credential.Status != identity.CredentialActive || credential.BindingVersion != p.BindingVersion() || credential.Key.KeyID != p.KeyID() {
		return model.Job{}, core.ErrAuthenticationFailed
	}
	if e = s.verifier.verify(ctx, r, source, credential.Key); e != nil {
		return model.Job{}, e
	}
	lease, e := tx.Nonces().Get(ctx, evm.NonceLeaseRef{Wallet: r.Job.Ref.Wallet, RequestID: r.Job.Ref.RequestID})
	if e != nil {
		return model.Job{}, e
	}
	slot, e := tx.Nonces().Slot(ctx, lease.Account, lease.Nonce)
	if e != nil {
		return model.Job{}, e
	}
	if slot.State != evm.NonceReserved || slot.Lease != lease.Ref || slot.Generation != r.NonceGeneration {
		return model.Job{}, core.ErrVersionConflict
	}
	return current, nil
}

type ConfirmationRecorder interface {
	RecordConfirmation(context.Context, storage.TxPorts, evm.ConfirmationRecord) error
}

func (s *EVMConfirmer) Confirm(ctx context.Context, q evm.ConfirmRequest) (evm.ConfirmationOutcome, error) {
	return s.confirm(ctx, q, nil, false)
}
func (s *EVMConfirmer) ConfirmRecorded(ctx context.Context, q evm.ConfirmRequest, r ConfirmationRecorder) (evm.ConfirmationOutcome, error) {
	if r == nil {
		return evm.ConfirmationOutcome{}, core.ErrInvalidArgument
	}
	return s.confirm(ctx, q, r, false)
}
func (s *EVMConfirmer) ConfirmAsyncMPC(ctx context.Context, q evm.ConfirmRequest, r ConfirmationRecorder) (evm.ConfirmationOutcome, error) {
	if r == nil {
		return evm.ConfirmationOutcome{}, core.ErrInvalidArgument
	}
	return s.confirm(ctx, q, r, true)
}
func (s *EVMConfirmer) confirm(ctx context.Context, q evm.ConfirmRequest, recorder ConfirmationRecorder, asyncMPC bool) (out evm.ConfirmationOutcome, err error) {
	defer func() {
		if err != nil {
			out = evm.ConfirmationOutcome{}
		}
	}()
	if s == nil || ctx == nil || q.Validate() != nil {
		return out, core.ErrInvalidArgument
	}
	select {
	case s.serial <- struct{}{}:
		defer func() { <-s.serial }()
	case <-ctx.Done():
		return out, ctx.Err()
	}
	hash, e := s.d.Confirmations.HashConfirmation(q.Body)
	if e != nil {
		return out, e
	}
	h := q.Proof.Message.Header
	resource := identity.MessageResource{Kind: identity.ResourceWallet, InstanceID: q.Body.Ref.Wallet.InstanceID, WalletID: q.Body.Ref.Wallet.WalletID}
	if h.BodyType != evm.ConfirmBodyType || h.BodyHash != hash || h.Environment != q.Body.Ref.Environment || h.Resource != resource {
		return out, core.ErrAuthenticationFailed
	}
	p, e := s.d.Authenticate.VerifyAgentRequest(ctx, q.Proof)
	if e != nil {
		return out, e
	}
	if p == nil || p.PrincipalType() != identity.PrincipalAgent || p.BodyType() != evm.ConfirmBodyType || p.BodyHash() != hash || p.Resource() != resource {
		return out, core.ErrAuthenticationFailed
	}
	if e = s.d.Authorize.Authorize(ctx, p, identity.ActionTransactionConfirm, resource); e != nil {
		return out, e
	}
	// Check before Replay, including its idempotent no-effect path. The final
	// effect and post-COMMIT read repeat this against the actual current rows.
	e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error { _, e := s.check(tx, q, p, asyncMPC); return e })
	if e != nil {
		return out, e
	}
	id, e := newPrepareID()
	if e != nil {
		return out, e
	}
	result, e := s.d.Replay.Execute(ctx, p, identity.ReplayExecution{OperationID: core.OperationID("confirm-" + id), BodyType: evm.ConfirmBodyType, BodyHash: hash}, func(c context.Context, tx storage.TxPorts, op core.OperationRef) ([]byte, error) {
		if _, e := s.check(tx, q, p, asyncMPC); e != nil {
			return nil, e
		}
		r, e := tx.Transactions().Confirm(c, q, op, s.d.Now(), asyncMPC)
		if e != nil {
			return nil, e
		}
		if recorder != nil {
			if e = recorder.RecordConfirmation(c, tx, r); e != nil {
				return nil, e
			}
		}
		return json.Marshal(r.Receipt())
	})
	if e != nil {
		return out, e
	}
	e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		current, e := s.check(tx, q, p, asyncMPC)
		if e != nil {
			return e
		}
		r, e := tx.Transactions().GetConfirmation(tx.Context(), q.Body.Ref)
		if e != nil {
			return e
		}
		raw, e := json.Marshal(r.Receipt())
		if e != nil || !bytes.Equal(raw, result.Operation.Result) || current.ConfirmationProofHash != r.Job.ConfirmationProofHash {
			return core.ErrStorageFailure
		}
		out = evm.ConfirmationOutcome{Receipt: r.Receipt(), Job: current}
		return nil
	})
	if e != nil {
		return evm.ConfirmationOutcome{}, e
	}
	if e = s.d.Authorize.Authorize(ctx, p, identity.ActionTransactionConfirm, resource); e != nil {
		return evm.ConfirmationOutcome{}, e
	}
	return out, nil
}
