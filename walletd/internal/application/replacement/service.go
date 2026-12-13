package replacement

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	auditapp "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/audit"
	journalapp "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/journal"
	address "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/address"
	audit "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/audit"
	chain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	journal "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/journal"
	outbox "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/outbox"
	quota "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/replacement"
	secret "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	auth "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/auth"
	ports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/evm"
	protocol "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"time"
)

type PolicyEvaluator interface {
	AssessReplacement(context.Context, storage.TxPorts, model.Record) (model.Assessment, error)
}
type NonceRPC interface {
	Selection() chain.Selection
	Header(context.Context, evm.BlockRequest) (evm.BlockHeader, error)
	Account(context.Context, evm.Address, uint64) (evm.AccountState, error)
}
type Dependencies struct {
	Networks        evm.Networks
	MPCVariantLimit func(context.Context, storage.TxPorts, model.Record) (uint64, error)
	Identity        protocol.CanonicalCodec
	Store           storage.UnitOfWork
	Agents          auth.AgentAuthenticator
	Owners          auth.OwnerAuthenticator
	Authorize       auth.APIAuthorizer
	Replay          auth.ReplayGuard
	Codec           ports.ReplacementCodec
	Plans           ports.PlanCodec
	Confirmations   ports.ConfirmationCodec
	Aborts          ports.AbortCodec
	Native          ports.NativeTransferCodec
	ERC20           ports.ERC20TransferCodec
	Contract        ports.TrustedContractCallCodec
	Capabilities    chain.KeyCapabilities
	Unsigned        ports.EIP1559UnsignedCodec
	Policy          PolicyEvaluator
	RPC             NonceRPC
	Audit           *auditapp.Service
	AuditRuntime    auditapp.Runtime
	Journal         *journalapp.Service
	JournalRuntime  journalapp.Runtime
	Destinations    []outbox.Destination
	Now             func() time.Time
	Lifetime        time.Duration
}
type Service struct {
	d      Dependencies
	serial chan struct{}
}

func New(d Dependencies) (*Service, error) {
	if d.Identity == nil || d.Store == nil || d.Agents == nil || d.Owners == nil || d.Authorize == nil || d.Replay == nil || d.Codec == nil || d.Plans == nil || d.Confirmations == nil || d.Aborts == nil || d.Native == nil || d.ERC20 == nil || d.Contract == nil || d.Capabilities.Validate() != nil || d.Unsigned == nil || d.Policy == nil || d.RPC == nil || evm.ValidateSelection(d.RPC.Selection()) != nil || d.Audit == nil || d.AuditRuntime == nil || d.Journal == nil || d.JournalRuntime == nil || d.Now == nil || d.Lifetime < time.Second || d.Lifetime > 15*time.Minute || len(d.Destinations) == 0 || len(d.Destinations) > 32 {
		return nil, core.ErrInvalidArgument
	}
	seen := map[string]bool{}
	for _, dest := range d.Destinations {
		if dest.Validate() != nil || seen[dest.ID] {
			return nil, core.ErrInvalidArgument
		}
		seen[dest.ID] = true
	}
	d.Destinations = append([]outbox.Destination(nil), d.Destinations...)
	return &Service{d, make(chan struct{}, 1)}, nil
}
func (s *Service) enter(ctx context.Context) error {
	select {
	case s.serial <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
func (s *Service) leave() { <-s.serial }
func identifier(prefix string) (string, error) {
	var v [16]byte
	if _, e := rand.Read(v[:]); e != nil {
		return "", core.ErrEntropyFailure
	}
	return prefix + hex.EncodeToString(v[:]), nil
}
func publicProofHash(pc protocol.CanonicalCodec, p model.Proof) ([32]byte, error) {
	var raw []byte
	var e error
	if p.Agent != nil {
		raw, e = pc.EncodeSignedAgentRequest(*p.Agent)
	} else if p.Owner != nil {
		raw, e = pc.EncodeSignedOwnerCommand(*p.Owner)
	} else {
		return [32]byte{}, core.ErrInvalidArgument
	}
	if e != nil {
		return [32]byte{}, e
	}
	h := sha256.New()
	h.Write([]byte("agent-wallet/authenticated-proof/v1\x00"))
	h.Write([]byte(p.Header().Domain))
	h.Write([]byte{0})
	h.Write(raw)
	return [32]byte(h.Sum(nil)), nil
}
func (s *Service) authenticate(ctx context.Context, p model.Proof, ref job.JobRef, hash [32]byte, action identity.APIAction) (identity.PrincipalContext, error) {
	if p.Validate() != nil || ref.Validate() != nil {
		return nil, core.ErrInvalidArgument
	}
	rule, ok := action.Permission()
	h := p.Header()
	resource := identity.MessageResource{Kind: identity.ResourceWallet, InstanceID: ref.Wallet.InstanceID, WalletID: ref.Wallet.WalletID}
	if !ok || h.BodyType != rule.BodyType || h.BodyHash != identity.MessageDigest(hash) || h.Domain != rule.Domain || h.Environment != ref.Environment || h.Resource != resource || rule.Principal != p.Principal() {
		return nil, core.ErrAuthenticationFailed
	}
	var principal identity.PrincipalContext
	var e error
	if p.Agent != nil {
		principal, e = s.d.Agents.VerifyAgentRequest(ctx, *p.Agent)
	} else {
		principal, e = s.d.Owners.VerifyOwnerCommand(ctx, *p.Owner)
	}
	if e != nil {
		return nil, e
	}
	if principal == nil || principal.BodyHash() != identity.MessageDigest(hash) || principal.BodyType() != rule.BodyType || principal.Resource() != resource {
		return nil, core.ErrAuthenticationFailed
	}
	if e = s.d.Authorize.Authorize(ctx, principal, action, resource); e != nil {
		return nil, e
	}
	return principal, nil
}

type sessions struct {
	a auditapp.Session
	j journalapp.Session
}

func (s sessions) close() {
	if s.j != nil {
		s.j.Close()
	}
	if s.a != nil {
		s.a.Close()
	}
}
func (s *Service) begin(ctx context.Context, lease secret.InstanceUnlockLease) (out sessions, err error) {
	defer func() {
		if err != nil {
			out.close()
			out = sessions{}
		}
	}()
	out.a, err = s.d.AuditRuntime.BeginAudit(ctx, lease)
	if err != nil {
		return
	}
	out.j, err = s.d.JournalRuntime.BeginJournal(ctx, lease)
	return
}
func (s *Service) fact(ctx context.Context, tx storage.TxPorts, ss sessions, ref job.JobRef, id string, kind audit.Kind, version core.StateVersion, hash [32]byte, critical bool) (journal.SignedRecord, error) {
	chain := audit.Chain{Environment: ref.Environment, Wallet: ref.Wallet, Actor: core.RoleLocal}
	if _, e := s.d.Audit.Append(ctx, tx, ss.a, audit.Request{Chain: chain, EventID: id, Fact: audit.Fact{Kind: kind, SubjectID: ref.RequestID, Version: version, StateHash: hash}}); e != nil {
		return journal.SignedRecord{}, e
	}
	if e := tx.Outbox().Enqueue(ctx, chain, id, s.d.Destinations, s.d.Now()); e != nil {
		return journal.SignedRecord{}, e
	}
	if !critical {
		return journal.SignedRecord{}, nil
	}
	return s.d.Journal.Append(ctx, tx, ss.j, chain, id)
}
func (s *Service) snapshot(ctx context.Context, tx storage.TxPorts, w quota.Scope) (quota.Snapshot, error) {
	snap, e := tx.Quota().Snapshot(ctx, w)
	if e != nil {
		return quota.Snapshot{}, e
	}
	for _, entry := range snap.Entries {
		if e := tx.Quota().Verify(ctx, entry.Ref); e != nil {
			return quota.Snapshot{}, e
		}
	}
	return snap, nil
}
func (s *Service) origin(ctx context.Context, tx storage.TxPorts, ref job.JobRef) (plan evm.TransactionPlan, anchor evm.NonceLeaseRef, slot quota.Slot, err error) {
	p, e := tx.Transactions().GetPrepared(ctx, ref)
	if e == nil {
		l, e := tx.Nonces().Get(ctx, evm.NonceLeaseRef{Wallet: ref.Wallet, RequestID: ref.RequestID})
		if e != nil {
			return plan, anchor, slot, e
		}
		n, _ := l.Nonce.Uint64()
		return p.Plan, l.Ref, quota.Slot{Account: l.Account, Nonce: n, Generation: l.Generation}, nil
	}
	if !errors.Is(e, core.ErrNotFound) {
		return plan, anchor, slot, e
	}
	r, e := tx.Replacements().Get(ctx, ref)
	if e != nil {
		return plan, anchor, slot, e
	}
	return r.Plan, r.Anchor, r.Slot, nil
}
func (s *Service) Grant(ctx context.Context, lease secret.InstanceUnlockLease, body model.Grant, proof identity.SignedOwnerCommand) (out model.GrantRecord, err error) {
	defer func() {
		if recover() != nil {
			err = core.ErrAuthorizationUnavailable
		}
		if err != nil {
			out = model.GrantRecord{}
		}
	}()
	if s == nil || ctx == nil || lease.Validate() != nil || body.Validate() != nil || lease.InstanceID != body.Source.Wallet.InstanceID {
		return out, core.ErrInvalidArgument
	}
	if body.Agent != nil {
		x := *body.Agent
		body.Agent = &x
	}
	if e := s.enter(ctx); e != nil {
		return out, e
	}
	defer s.leave()
	hash, e := s.d.Codec.HashGrant(body)
	if e != nil {
		return out, e
	}
	principal, e := s.authenticate(ctx, model.Proof{Owner: &proof}, body.Source, hash, identity.ActionNonceRepairGrant)
	if e != nil {
		return out, e
	}
	ss, e := s.begin(ctx, lease)
	if e != nil {
		return out, e
	}
	defer ss.close()
	id, e := identifier("nonce-grant-")
	if e != nil {
		return out, e
	}
	result, e := s.d.Replay.Execute(ctx, principal, identity.ReplayExecution{OperationID: core.OperationID(id), BodyType: proof.Message.Header.BodyType, BodyHash: identity.MessageDigest(hash)}, func(c context.Context, tx storage.TxPorts, op core.OperationRef) ([]byte, error) {
		out = model.GrantRecord{Body: body, Proof: proof, Hash: hash, Operation: op, CreatedAt: s.d.Now().UTC()}
		if e := tx.Replacements().CreateGrant(c, out); e != nil {
			return nil, e
		}
		ref := body.Source
		ref.RequestID = body.GrantID
		if _, e = s.fact(c, tx, ss, ref, quota.EventID(ref, "repair-grant"), audit.PolicyActivated, 1, hash, true); e != nil {
			return nil, e
		}
		return json.Marshal(struct {
			Wallet core.WalletRef
			ID     string
			Hash   [32]byte
		}{body.Source.Wallet, body.GrantID, hash})
	})
	if e != nil {
		return out, e
	}
	_ = result
	err = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		var e error
		out, e = tx.Replacements().Grant(tx.Context(), body.Source.Wallet, body.GrantID)
		return e
	})
	return
}
func (s *Service) plan(ctx context.Context, source address.Record, intent evm.TransactionIntent, params evm.EIP1559Parameters) (evm.TransactionPlan, error) {
	caps := s.d.Capabilities
	if source.Scope.BackendID == wallet.MPCBackendID {
		caps = evm.MPCKeyCapabilities()
	}
	switch intent.OperationKind() {
	case evm.NativeTransfer:
		i, _ := intent.Native()
		return s.d.Native.Canonicalize(ctx, evm.NativeTransferPreparation{Intent: i, Source: source, Capabilities: caps, Parameters: params})
	case evm.ERC20Transfer:
		i, _ := intent.Token()
		return s.d.ERC20.Canonicalize(ctx, evm.ERC20TransferPreparation{Intent: i, Source: source, Capabilities: caps, Parameters: params})
	case evm.TrustedContractCall:
		i, _ := intent.Contract()
		return s.d.Contract.Canonicalize(ctx, evm.TrustedContractCallPreparation{Intent: i, Source: source, Capabilities: caps, Parameters: params})
	}
	return evm.TransactionPlan{}, core.ErrInvalidArgument
}
func (s *Service) Prepare(ctx context.Context, q model.PrepareRequest) (out model.Record, err error) {
	defer func() {
		if recover() != nil {
			err = core.ErrAuthorizationUnavailable
		}
		if err != nil {
			out = model.Record{}
		}
	}()
	if s == nil || ctx == nil || q.Validate() != nil {
		return out, core.ErrInvalidArgument
	}
	q.Proof = q.Proof.Clone()
	if e := s.enter(ctx); e != nil {
		return out, e
	}
	defer s.leave()
	hash, e := s.d.Codec.HashReplacement(q.Body)
	if e != nil {
		return out, e
	}
	action, e := model.PrepareAction(q.Body.Kind, q.Proof.Principal())
	if e != nil {
		return out, e
	}
	principal, e := s.authenticate(ctx, q.Proof, q.Body.Source, hash, action)
	if e != nil {
		return out, e
	}
	var sourcePlan evm.TransactionPlan
	var sourceAddress address.Record
	var anchor evm.NonceLeaseRef
	var slot quota.Slot
	var replay bool
	e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		r, e := tx.Replacements().Find(tx.Context(), q)
		if e == nil {
			if r.State == model.Aborted || r.State == model.Settled || !s.d.Now().Before(r.ValidUntil) {
				return core.ErrInvalidTransition
			}
			out = r
			replay = true
			return nil
		}
		if !errors.Is(e, core.ErrNotFound) {
			return e
		}
		sourceAddress, e = tx.Addresses().Get(tx.Context(), q.Body.Intent.Scope().From)
		if e != nil {
			return e
		}
		sourcePlan, anchor, slot, e = s.origin(tx.Context(), tx, q.Body.Source)
		return e
	})
	if e != nil {
		return out, e
	}
	var params evm.EIP1559Parameters
	var observed evm.AccountState
	var observedAt time.Time
	if !replay {
		if s.d.RPC.Selection() != sourcePlan.Header().Binding.Selection {
			return out, core.ErrScopeMismatch
		}
		header, e := s.d.RPC.Header(ctx, evm.BlockRequest{Tag: evm.BlockLatest})
		if e != nil {
			return out, e
		}
		observed, e = s.d.RPC.Account(ctx, slot.Account.Address, header.Reference.Number)
		if e != nil {
			return out, e
		}
		if header.Validate() != nil || observed.At != header.Reference || observed.Balance.Validate() != nil || observed.PendingNonce < observed.ConfirmedNonce {
			return out, evm.ErrRPCResponse
		}
		params = sourcePlan.Parameters()
		params.Quote = evm.FeeQuote{} // An original quote describes only its own transaction.
		params.Units = q.Body.Intent.Scope().Units
		fees := q.Body.Intent.Fees()
		params.GasLimit = fees.MaxGasLimit
		params.MaxFeePerGas = fees.MaxFeePerGas
		params.MaxPriorityFeePerGas = fees.MaxPriorityFeePerGas
		if params.FeeContract == evm.AdditiveEstimateV1 {
			estimator, ok := s.d.RPC.(interface {
				QuoteConfirmedPlan(context.Context, evm.TransactionPlan, evm.BlockReference) (evm.FeeQuote, error)
			})
			if !ok {
				return out, core.ErrAuthorizationUnavailable
			}
			draft, err := s.plan(ctx, sourceAddress, q.Body.Intent, params)
			if err != nil {
				return out, err
			}
			params.Quote, err = estimator.QuoteConfirmedPlan(ctx, draft, header.Reference)
			if err != nil {
				return out, err
			}
		}
		observedAt = s.d.Now().UTC()
	}
	requestID, e := identifier("variant-")
	if e != nil {
		return out, e
	}
	opID, e := identifier("variant-prepare-")
	if e != nil {
		return out, e
	}
	result, e := s.d.Replay.Execute(ctx, principal, identity.ReplayExecution{OperationID: core.OperationID(opID), BodyType: q.Proof.Header().BodyType, BodyHash: identity.MessageDigest(hash)}, func(c context.Context, tx storage.TxPorts, op core.OperationRef) ([]byte, error) {
		old, e := tx.Replacements().Find(c, q)
		if e == nil {
			if old.State == model.Aborted || old.State == model.Settled || !s.d.Now().Before(old.ValidUntil) {
				return nil, core.ErrInvalidTransition
			}
			return json.Marshal(model.Receipt{Ref: old.Ref, PlanHash: old.PlanHash, Version: 2, State: model.Prepared})
		}
		if !errors.Is(e, core.ErrNotFound) {
			return nil, e
		}
		if replay {
			return nil, core.ErrStorageFailure
		}
		parent, currentAnchor, currentSlot, e := s.origin(c, tx, q.Body.Source)
		if e != nil {
			return nil, e
		}
		if !parent.Equal(sourcePlan) || currentAnchor != anchor || currentSlot != slot {
			return nil, core.ErrVersionConflict
		}
		source, e := tx.Addresses().Get(c, q.Body.Intent.Scope().From)
		if e != nil {
			return nil, e
		}
		plan, e := s.plan(c, source, q.Body.Intent, params)
		if e != nil {
			return nil, e
		}
		if e = model.VerifyPlan(parent, plan, q.Body.Kind); e != nil {
			return nil, e
		}
		cost, e := (evm.EIP1559FeeBounds{MaxGasLimit: params.GasLimit, MaxFeePerGas: params.MaxFeePerGas, MaxPriorityFeePerGas: params.MaxPriorityFeePerGas}).MaxNativeFee()
		if e != nil {
			return nil, e
		}
		if params.FeeContract == evm.AdditiveEstimateV1 {
			cost, e = quota.Add(cost, params.Quote.L1DataFee)
			if e != nil {
				return nil, e
			}
			cost, e = quota.Add(cost, params.Quote.OperatorFee)
			if e != nil {
				return nil, e
			}
		}
		outlay, e := quota.Add(plan.Value(), cost)
		if e != nil {
			return nil, e
		}
		if quota.Compare(observed.Balance, outlay) < 0 {
			return nil, model.InsufficientBalance
		}

		ph, e := s.d.Plans.HashPlan(plan)
		if e != nil {
			return nil, e
		}
		now := s.d.Now().UTC()
		ref := q.Body.Source
		ref.RequestID = requestID
		out = model.Record{Ref: ref, Request: q, Plan: plan, PlanHash: ph, Slot: slot, Anchor: anchor, State: model.Prepared, Version: 2, CreatedAt: now, UpdatedAt: now, ValidUntil: now.Add(s.d.Lifetime), Operation: op}
		if q.Body.Kind == model.Fill {
			nonce, _ := evm.NewNonce(slot.Nonce)
			physical, e := tx.Nonces().Slot(c, slot.Account, nonce)
			if e != nil {
				return nil, e
			}
			if physical.State == evm.NonceReusable && physical.Generation == q.Body.Generation {
				out.OwnsSlot = true
				out.Anchor = evm.NonceLeaseRef{Wallet: ref.Wallet, RequestID: ref.RequestID}
				out.Slot.Generation++
			} else {
				rootRef := ref
				rootRef.RequestID = physical.Lease.RequestID
				root, e := tx.Replacements().Get(c, rootRef)
				if e != nil || !root.OwnsSlot || root.Request.Body.GrantHash != q.Body.GrantHash || physical.State != evm.NonceReserved || physical.Generation != q.Body.Generation+1 {
					return nil, core.ErrVersionConflict
				}
				out.Anchor = physical.Lease
				out.Slot.Generation = physical.Generation
			}
		}
		if !q.Body.Kind.UsesWalletPolicy() {
			grant, e := tx.Replacements().Grant(c, ref.Wallet, q.Body.GrantID)
			if e != nil {
				return nil, e
			}
			until := time.UnixMilli(int64(grant.Body.ExpiresAt)).UTC()
			if until.Before(out.ValidUntil) {
				out.ValidUntil = until
			}
			group, e := tx.Replacements().ForSlot(c, out.Anchor, out.Slot.Generation)
			if e != nil {
				return nil, e
			}
			var granted uint64
			for _, v := range group {
				if v.Request.Body.GrantHash == q.Body.GrantHash {
					granted++
				}
			}
			if granted >= grant.Body.MaxVariants {
				return nil, core.ErrAuthorizationDenied
			}
		}
		assessment, e := s.assess(c, tx, out, true)
		if e != nil {
			return nil, e
		}
		group, e := tx.Replacements().ForSlot(c, out.Anchor, out.Slot.Generation)
		if e != nil {
			return nil, e
		}
		base := uint64(1)
		if out.OwnsSlot {
			base = 0
		} else if root, e := tx.Replacements().Get(c, job.JobRef{Environment: ref.Environment, Wallet: ref.Wallet, RequestID: out.Anchor.RequestID}); e == nil && root.OwnsSlot {
			base = 0
		} else if e != nil && !errors.Is(e, core.ErrNotFound) {
			return nil, e
		}
		if uint64(len(group))+base+1 > assessment.MaxVariants {
			return nil, quota.Insufficient
		}
		cursor, e := tx.Nonces().Cursor(c, slot.Account)
		if e != nil {
			return nil, e
		}
		allocation := model.Allocation{Expected: cursor, Observation: observed, ObservedAt: observedAt}
		if out.OwnsSlot {
			proofHash, e := publicProofHash(s.d.Identity, q.Proof)
			if e != nil {
				return nil, e
			}
			requestHash := sha256.Sum256(append(append([]byte("agent-wallet/repair-slot-allocation/v1\x00"+requestID), ph[:]...), proofHash[:]...))
			nonce, _ := evm.NewNonce(slot.Nonce)
			allocation.Lease = evm.NonceLease{Ref: out.Anchor, Account: slot.Account, AddressID: source.Ref.AddressID, PlanVersion: evm.PlanVersion, RequestHash: requestHash, Nonce: nonce, State: evm.NonceAllocated, Version: 1, Generation: out.Slot.Generation, ObservedBlock: observed.At, ConfirmedNonce: observed.ConfirmedNonce, PendingNonce: observed.PendingNonce, ObservedAt: observedAt, CreatedAt: now}
		}
		if e = tx.Replacements().Prepare(c, out, &allocation); e != nil {
			return nil, e
		}
		return json.Marshal(out.Receipt())
	})
	if e != nil {
		return out, e
	}
	var receipt model.Receipt
	if json.Unmarshal(result.Operation.Result, &receipt) != nil {
		return out, core.ErrStorageFailure
	}
	err = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		var e error
		out, e = tx.Replacements().Get(tx.Context(), receipt.Ref)
		if e != nil {
			return e
		}
		if out.PlanHash != receipt.PlanHash || out.State == model.Aborted || out.State == model.Settled {
			return core.ErrInvalidTransition
		}
		return nil
	})
	return
}
