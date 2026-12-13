package transaction

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	address "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/address"
	chain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	auth "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/auth"
	evmports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/evm"
	protocol "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
	ports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"time"
)

// Dependencies are fixed by Bootstrap; none are request-controlled. Nonce
// coordination is constructed against exactly Store, preserving one UOW.
type FeeEstimator interface {
	EstimateFees(context.Context, evm.TransactionPlan, evm.BlockReference) (evm.FeeQuote, error)
}

type EVMPrepareDependencies struct {
	Estimator           FeeEstimator
	Network             evm.Network
	MPCTransactionAgent AgentResolver
	Store               ports.UnitOfWork
	Authenticate        auth.AgentAuthenticator
	Authorize           auth.APIAuthorizer
	Replay              auth.ReplayGuard
	RPC                 NonceRPC
	Intents             evmports.IntentCodec
	Plans               evmports.PlanCodec
	Native              evmports.NativeTransferCodec
	ERC20               evmports.ERC20TransferCodec
	Contract            evmports.TrustedContractCallCodec
	Signatures          protocol.IdentitySignatures
	Capabilities        chain.KeyCapabilities
	Fees                evm.PrepareFeeSchedule
	Lifetime            time.Duration
	MaxOutstanding      uint64
	Now                 func() time.Time
}
type EVMPreparer struct {
	d      EVMPrepareDependencies
	nonces *EVMNonceCoordinator
	serial chan struct{}
}
type PrepareRequest struct {
	CheckWallet func(context.Context, bool) error
	PolicyFees  func(context.Context, ports.TxPorts, evm.TransactionIntent, identity.SignedAgentRequest) (evm.EIP1559FeeBounds, error)
	Intent      evm.TransactionIntent
	Proof       identity.SignedAgentRequest
}

func NewEVMPreparer(d EVMPrepareDependencies) (*EVMPreparer, error) {
	if d.Store == nil || d.Authenticate == nil || d.Authorize == nil || d.Replay == nil || d.RPC == nil || d.Intents == nil || d.Plans == nil || d.Native == nil || d.ERC20 == nil || d.Contract == nil || d.Signatures == nil || d.Capabilities.Validate() != nil || (d.Fees != (evm.PrepareFeeSchedule{}) && d.Fees.Validate() != nil) || d.MaxOutstanding == 0 || d.MaxOutstanding > core.MaxVersion || d.Now == nil {
		return nil, core.ErrInvalidArgument
	}
	if d.Lifetime == 0 {
		d.Lifetime = evm.DefaultPrepareLifetime
	}
	if d.Lifetime < time.Second || d.Lifetime > 24*time.Hour {
		return nil, core.ErrInvalidArgument
	}
	n, e := NewEVMNonceCoordinator(d.Store, d.RPC, d.Now)
	if e != nil {
		return nil, e
	}
	return &EVMPreparer{d: d, nonces: n, serial: make(chan struct{}, 1)}, nil
}
func prepareKey(p identity.PrincipalContext) evm.PrepareKey {
	return evm.PrepareKey{Environment: "", Wallet: core.WalletRef{InstanceID: p.Resource().InstanceID, WalletID: p.Resource().WalletID}, AgentID: p.PrincipalID(), CredentialVersion: p.CredentialVersion(), IdempotencyKey: p.RequestBinding().IdempotencyKey}
}
func newPrepareID() (string, error) {
	var raw [16]byte
	if _, e := rand.Read(raw[:]); e != nil {
		return "", core.ErrEntropyFailure
	}
	return "tx-" + hex.EncodeToString(raw[:]), nil
}
func (s *EVMPreparer) canonicalize(ctx context.Context, i evm.TransactionIntent, source address.Record, p evm.EIP1559Parameters) (evm.TransactionPlan, error) {
	switch i.OperationKind() {
	case evm.NativeTransfer:
		v, e := i.Native()
		if e != nil {
			return evm.TransactionPlan{}, e
		}
		return s.d.Native.Canonicalize(ctx, evm.NativeTransferPreparation{Intent: v, Source: source, Capabilities: sourceCapabilities(source, s.d.Capabilities), Parameters: p})
	case evm.ERC20Transfer:
		v, e := i.Token()
		if e != nil {
			return evm.TransactionPlan{}, e
		}
		return s.d.ERC20.Canonicalize(ctx, evm.ERC20TransferPreparation{Intent: v, Source: source, Capabilities: sourceCapabilities(source, s.d.Capabilities), Parameters: p})
	case evm.TrustedContractCall:
		v, e := i.Contract()
		if e != nil {
			return evm.TransactionPlan{}, e
		}
		return s.d.Contract.Canonicalize(ctx, evm.TrustedContractCallPreparation{Intent: v, Source: source, Capabilities: sourceCapabilities(source, s.d.Capabilities), Parameters: p})
	}
	return evm.TransactionPlan{}, core.ErrInvalidArgument
}

func (s *EVMPreparer) verifyStored(ctx context.Context, r evm.PreparedRecord, source address.Record, key identity.CredentialKey) error {
	return (storedPlanVerifier{Intents: s.d.Intents, Plans: s.d.Plans, Native: s.d.Native, ERC20: s.d.ERC20, Contract: s.d.Contract, Signatures: s.d.Signatures, Capabilities: s.d.Capabilities}).verify(ctx, r, source, key)
}

type PreparedRecorder interface {
	RecordPrepared(context.Context, ports.TxPorts, evm.PreparedRecord) error
}

func (s *EVMPreparer) Prepare(ctx context.Context, q PrepareRequest) (evm.PreparedRecord, error) {
	return s.prepare(ctx, q, nil)
}
func (s *EVMPreparer) PrepareRecorded(ctx context.Context, q PrepareRequest, r PreparedRecorder) (evm.PreparedRecord, error) {
	if r == nil {
		return evm.PreparedRecord{}, core.ErrInvalidArgument
	}
	return s.prepare(ctx, q, r)
}
func (s *EVMPreparer) prepare(ctx context.Context, q PrepareRequest, recorder PreparedRecorder) (out evm.PreparedRecord, err error) {
	defer func() {
		if err != nil {
			out = evm.PreparedRecord{}
		}
	}()
	if s == nil || s.serial == nil || ctx == nil || q.Intent.Validate() != nil || q.Proof.Validate() != nil {
		return out, core.ErrInvalidArgument
	}
	// One cancellable entry for the configured Store avoids starvation between
	// the several short reads and final Replay UOW. Database CAS/unique keys still
	// protect independently constructed services and other business transactions.
	select {
	case s.serial <- struct{}{}:
		defer func() { <-s.serial }()
	case <-ctx.Done():
		return out, ctx.Err()
	}
	if e := ctx.Err(); e != nil {
		return out, e
	}
	hash, e := s.d.Intents.HashIntent(q.Intent)
	if e != nil {
		return out, e
	}
	h := q.Proof.Message.Header
	scope := q.Intent.Scope()
	resource := identity.MessageResource{Kind: identity.ResourceWallet, InstanceID: scope.From.Wallet.InstanceID, WalletID: scope.From.Wallet.WalletID}
	if h.BodyType != evm.PrepareBodyType || h.BodyHash != hash || h.Resource != resource {
		return out, core.ErrAuthenticationFailed
	}
	principal, e := s.d.Authenticate.VerifyAgentRequest(ctx, q.Proof)
	if e != nil {
		return out, e
	}
	if e = s.d.Authorize.Authorize(ctx, principal, identity.ActionTransactionPrepare, resource); e != nil {
		return out, e
	}
	if principal == nil || principal.PrincipalType() != identity.PrincipalAgent || principal.BodyHash() != hash || principal.BodyType() != evm.PrepareBodyType || principal.Resource() != resource {
		return out, core.ErrAuthenticationFailed
	}
	key := prepareKey(principal)
	key.Environment = h.Environment
	var existing evm.PreparedRecord
	var source address.Record
	var fresh bool
	var ownerFees evm.EIP1559FeeBounds
	e = s.d.Store.WithinTransaction(ctx, func(tx ports.TxPorts) error {
		var e error
		existing, e = tx.Transactions().FindPrepared(tx.Context(), key)
		fresh = errors.Is(e, core.ErrNotFound)
		if e != nil && !fresh {
			return e
		}
		if fresh && scope.FeeSelection == "" && s.d.Fees == (evm.PrepareFeeSchedule{}) {
			return core.ErrInvalidMessageEncoding
		}
		if fresh && scope.FeeSelection != "" {
			if q.PolicyFees == nil || s.d.Network == (evm.Network{}) {
				return core.ErrAuthorizationUnavailable
			}
			ownerFees, e = q.PolicyFees(tx.Context(), tx, q.Intent, q.Proof)
			if e != nil {
				return e
			}
			if e = s.d.Network.CheckNewContract(scope.Selection, scope.FeeContract); e != nil {
				return e
			}
			if scope.FeeSelection == evm.FeesExact {
				requested := q.Intent.Fees()
				allowed := ownerFees.Intersect(requested)
				switch {
				case allowed.MaxGasLimit != requested.MaxGasLimit:
					return evm.ErrPolicyGasLimit
				case allowed.MaxFeePerGas != requested.MaxFeePerGas:
					return evm.ErrPolicyFeeCap
				case allowed.MaxPriorityFeePerGas != requested.MaxPriorityFeePerGas:
					return evm.ErrPolicyTipCap
				}
			}
		}
		if !fresh {
			current, e := tx.Transactions().GetJob(tx.Context(), existing.Job.Ref)
			if e != nil {
				return e
			}
			if current.State == model.Cancelled || current.State == model.Expired || current.PlanState == model.PlanInvalidated || !existing.ValidUntil.IsZero() && !s.d.Now().Before(existing.ValidUntil) {
				return core.ErrInvalidTransition
			}
			if existing.Proof.Message.Request.RequestID != principal.RequestBinding().RequestID || existing.Job.IntentHash != [32]byte(hash) {
				return core.ErrIdempotencyConflict
			}
			op, e := tx.Operations().Get(tx.Context(), existing.Operation)
			if e != nil {
				return e
			}
			if op.State != core.OperationSucceeded {
				return core.ErrStorageFailure
			}
		}
		source, e = tx.Addresses().Get(tx.Context(), scope.From)
		return e
	})
	if e != nil {
		return out, e
	}
	requestID, e := newPrepareID()
	if e != nil {
		return out, e
	}
	operation := core.OperationID("prepare-" + requestID)
	var initial model.Job
	var noncePrep *NoncePreparation
	var quoted *evm.TransactionPlan
	var quotedGeneration core.StateVersion
	dynamic := s.d.Network != (evm.Network{})
	if fresh {
		if q.CheckWallet != nil {
			if e := q.CheckWallet(ctx, source.Scope.BackendID == wallet.MPCBackendID); e != nil {
				return out, e
			}
		}
		if scope.FeeContract != "" && s.d.Network.Decimals != scope.Units.Native.Decimals {
			return out, core.ErrScopeMismatch
		}
		if dynamic {
			if s.d.Estimator == nil || scope.FeeContract.Rule() != s.d.Network.Rule {
				return out, core.ErrAuthorizationUnavailable
			}
		} else if err := s.d.Network.CheckNewContract(scope.Selection, scope.FeeContract); err != nil {
			return out, err
		}
		now := s.d.Now()
		if !core.ValidTime(now) {
			return out, core.ErrInvalidArgument
		}
		initial = model.Job{Ref: model.JobRef{Environment: h.Environment, Wallet: scope.From.Wallet, RequestID: requestID}, Binding: source.PlanBinding(), Agent: model.AgentBinding{Credential: identity.AgentCredentialRef{Wallet: scope.From.Wallet, AgentID: principal.PrincipalID(), CredentialVersion: principal.CredentialVersion()}, BindingVersion: principal.BindingVersion(), KeyID: principal.KeyID()}, IntentHash: [32]byte(hash), State: model.IntentReceived, PlanState: model.PlanAbsent, RecordVersion: core.RecordVersion{Version: 1, CreatedAt: now, UpdatedAt: now}}
		// The nonce reader and estimator share a fixed RPC client in production.
		// Separate clients verify their own endpoints, including B's independent reads.
		rpcCtx := ctx
		if reader, ok := s.d.RPC.(interface {
			WithVerifiedChain(context.Context) (context.Context, error)
		}); ok {
			rpcCtx, e = reader.WithVerifiedChain(ctx)
			if e != nil {
				return out, e
			}
		}
		noncePrep, e = s.nonces.Prepare(rpcCtx, NonceRequest{Job: initial, PlanVersion: evm.PlanVersion})
		if e != nil {
			return out, e
		}
		if dynamic {
			var candidate evm.NonceSelection
			e = s.d.Store.WithinTransaction(ctx, func(tx ports.TxPorts) error {
				var err error
				candidate, err = tx.Nonces().Select(tx.Context(), noncePrep.account, noncePrep.observation.ConfirmedNonce, noncePrep.observation.PendingNonce)
				return err
			})
			if e != nil {
				return out, e
			}
			quotedGeneration = candidate.Generation
			plan, err := s.quotePlan(rpcCtx, q.Intent, source, candidate.Nonce, noncePrep.observation.At, ownerFees)
			if err != nil {
				return out, err
			}
			quoted = &plan
		}
	}
	// Replay owns the only write transaction. It revalidates live identity and
	// exact scope at entry/exit; its callback contains no RPC/private signing.
	result, e := s.d.Replay.Execute(ctx, principal, identity.ReplayExecution{OperationID: operation, BodyType: evm.PrepareBodyType, BodyHash: hash}, func(c context.Context, tx ports.TxPorts, op core.OperationRef) ([]byte, error) {
		if !fresh || noncePrep == nil {
			return nil, core.ErrStorageFailure
		}
		lease, e := s.nonces.Lease(tx, noncePrep, s.d.MaxOutstanding)
		if e != nil {
			return nil, e
		}
		latest, e := tx.Addresses().Get(c, scope.From)
		if e != nil {
			return nil, e
		}
		if latest != source {
			return nil, core.ErrScopeMismatch
		}
		var plan evm.TransactionPlan
		if quoted != nil {
			if quoted.Parameters().Nonce != lease.Nonce || quotedGeneration != lease.Generation {
				return nil, core.ErrVersionConflict
			}
			plan = *quoted
		} else {
			plan, e = s.ceilingPlan(c, q.Intent, source, lease.Nonce)
			if e != nil {
				return nil, e
			}
		}
		planHash, e := s.d.Plans.HashPlan(plan)
		if e != nil {
			return nil, e
		}
		job := initial
		job.State = model.Prepared
		job.PlanState = model.PlanPrepared
		job.Plan = model.PlanCommitment{Binding: job.Binding, SchemaVersion: evm.PlanVersion, Hash: planHash}
		job.Version = 2
		job.UpdatedAt = s.d.Now()
		if e = initial.ValidateUpdate(initial.Expected(), job, model.Progress); e != nil {
			return nil, e
		}
		event := model.PreparedEvent{ID: "prepared-" + requestID, Ref: job.Ref, Sequence: 1, Kind: "PREPARED", PlanHash: planHash, JobVersion: 2, CreatedAt: job.UpdatedAt}
		record := evm.PreparedRecord{ValidUntil: job.UpdatedAt.Add(s.d.Lifetime), NonceGeneration: lease.Generation, Job: job, Intent: q.Intent, Plan: plan, Proof: q.Proof, Operation: op, Event: event}
		if e = tx.Transactions().CreatePrepared(c, record); e != nil {
			return nil, e
		}
		if recorder != nil {
			if e = recorder.RecordPrepared(c, tx, record); e != nil {
				return nil, e
			}
		}
		return json.Marshal(record.Receipt())
	})
	if e != nil {
		return out, e
	}
	// Only after known COMMIT: fetch the immutable original outcome, including
	// when another concurrent request won this same idempotency key.
	e = s.d.Store.WithinTransaction(ctx, func(tx ports.TxPorts) error {
		var e error
		out, e = tx.Transactions().FindPrepared(tx.Context(), key)
		if e != nil {
			return e
		}
		current, e := tx.Transactions().GetJob(tx.Context(), out.Job.Ref)
		if e != nil {
			return e
		}
		if current.State == model.Cancelled || current.State == model.Expired || current.PlanState == model.PlanInvalidated || !out.ValidUntil.IsZero() && !s.d.Now().Before(out.ValidUntil) {
			return core.ErrInvalidTransition
		}
		expected, e := json.Marshal(out.Receipt())
		if e != nil || string(expected) != string(result.Operation.Result) || out.Operation != result.Operation.Ref || out.Job.IntentHash != [32]byte(hash) || out.Proof.Message.Request.RequestID != principal.RequestBinding().RequestID {
			return core.ErrStorageFailure
		}
		source, e = tx.Addresses().Get(tx.Context(), scope.From)
		if e != nil {
			return e
		}
		credential, e := transactionAgent(tx.Context(), tx, out.Job.Agent.Credential, out.Job.Binding.BackendID, s.d.MPCTransactionAgent)
		if e != nil {
			return e
		}
		return s.verifyStored(tx.Context(), out, source, credential.Key)
	})
	if e != nil {
		return evm.PreparedRecord{}, e
	}
	if e = s.d.Authorize.Authorize(ctx, principal, identity.ActionTransactionPrepare, resource); e != nil {
		return evm.PreparedRecord{}, e
	}
	return out, nil
}

func (s *EVMPreparer) ceilingPlan(ctx context.Context, i evm.TransactionIntent, source address.Record, nonce evm.Nonce) (evm.TransactionPlan, error) {
	fees, e := s.d.Fees.For(i.OperationKind())
	if e != nil {
		return evm.TransactionPlan{}, e
	}
	if s.d.Network != (evm.Network{}) {
		fees = fees.Intersect(i.Fees())
	}
	return s.feePlan(ctx, i, source, nonce, fees)
}
func (s *EVMPreparer) feePlan(ctx context.Context, i evm.TransactionIntent, source address.Record, nonce evm.Nonce, fees evm.EIP1559FeeBounds) (evm.TransactionPlan, error) {
	from, e := evm.ParseCanonicalAddress(source.NormalizedAddress)
	if e != nil {
		return evm.TransactionPlan{}, e
	}
	return s.canonicalize(ctx, i, source, evm.EIP1559Parameters{Units: i.Scope().Units, FeeContract: i.Scope().FeeContract, From: from, Nonce: nonce, GasLimit: fees.MaxGasLimit, MaxFeePerGas: fees.MaxFeePerGas, MaxPriorityFeePerGas: fees.MaxPriorityFeePerGas})
}

func (s *EVMPreparer) quotePlan(ctx context.Context, i evm.TransactionIntent, source address.Record, nonce evm.Nonce, at evm.BlockReference, ownerFees evm.EIP1559FeeBounds) (evm.TransactionPlan, error) {
	var ceiling evm.TransactionPlan
	var err error
	switch i.Scope().FeeSelection {
	case evm.FeesAutomatic:
		ceiling, err = s.feePlan(ctx, i, source, nonce, ownerFees)
	case evm.FeesExact:
		ceiling, err = s.feePlan(ctx, i, source, nonce, i.Fees())
	default:
		ceiling, err = s.ceilingPlan(ctx, i, source, nonce)
	}
	if err != nil {
		return evm.TransactionPlan{}, err
	}
	var q evm.FeeQuote
	if i.Scope().FeeSelection == evm.FeesExact {
		reader, ok := s.d.Estimator.(interface {
			QuoteConfirmedPlan(context.Context, evm.TransactionPlan, evm.BlockReference) (evm.FeeQuote, error)
		})
		if !ok {
			return evm.TransactionPlan{}, core.ErrAuthorizationUnavailable
		}
		q, err = reader.QuoteConfirmedPlan(ctx, ceiling, at)
	} else {
		q, err = s.d.Estimator.EstimateFees(ctx, ceiling, at)
	}
	if err != nil {
		return evm.TransactionPlan{}, err
	}
	params := ceiling.Parameters()
	selected := evm.EIP1559FeeBounds{MaxGasLimit: q.GasLimit, MaxFeePerGas: q.MaxFeePerGas, MaxPriorityFeePerGas: q.MaxPriorityFeePerGas}
	bounds := evm.EIP1559FeeBounds{MaxGasLimit: params.GasLimit, MaxFeePerGas: params.MaxFeePerGas, MaxPriorityFeePerGas: params.MaxPriorityFeePerGas}
	if q.NativeSymbol != s.d.Network.Symbol || q.NativeDecimals != s.d.Network.Decimals || selected.Intersect(bounds) != selected || q.BlockNumber != at.Number || q.BlockHash != "0x"+hex.EncodeToString(at.Hash[:]) {
		return evm.TransactionPlan{}, core.ErrScopeMismatch
	}
	params.GasLimit, params.MaxFeePerGas, params.MaxPriorityFeePerGas = q.GasLimit, q.MaxFeePerGas, q.MaxPriorityFeePerGas
	params.Quote = q
	return s.canonicalize(ctx, i, source, params)
}
