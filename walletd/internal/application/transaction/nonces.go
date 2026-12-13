// Package transaction coordinates transaction resources in the caller's UOW.
package transaction

import (
	"context"
	"errors"
	"fmt"
	address "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/address"
	chain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	ports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"log/slog"
	"time"
)

// NonceRPC is a narrow consumer interface satisfied by the configured read-only
// EVM RPC adapter. No URL, caller-selected nonce or broadcast method is exposed.
type NonceRPC interface {
	Selection() chain.Selection
	Header(context.Context, evm.BlockRequest) (evm.BlockHeader, error)
	Account(context.Context, evm.Address, uint64) (evm.AccountState, error)
}

const nonceObservationTTL = 30 * time.Second

type NonceRequest struct {
	Job         model.Job
	PlanVersion uint32
}

func (q NonceRequest) Validate() error {
	if q.Job.ValidateCreate() != nil || evm.ValidateSelection(q.Job.Binding.Selection) != nil || q.PlanVersion != evm.PlanVersion {
		return core.ErrInvalidArgument
	}
	return nil
}

func nonceRequestHash(q NonceRequest) [32]byte { return evm.NonceRequestHash(q.Job, q.PlanVersion) }

type EVMNonceCoordinator struct {
	store     ports.UnitOfWork
	rpc       NonceRPC
	selection chain.Selection
	now       func() time.Time
}

func NewEVMNonceCoordinator(store ports.UnitOfWork, rpc NonceRPC, now func() time.Time) (*EVMNonceCoordinator, error) {
	if store == nil || rpc == nil || now == nil || evm.ValidateSelection(rpc.Selection()) != nil {
		return nil, core.ErrInvalidArgument
	}
	return &EVMNonceCoordinator{store: store, rpc: rpc, selection: rpc.Selection(), now: now}, nil
}

// NoncePreparation has no allocation or signature authority. Only this service
// constructs it, after reading actual ownership and a bounded RPC observation.
// It cannot be serialized or submitted as an API/storage DTO.
type NoncePreparation struct {
	service     *EVMNonceCoordinator
	request     NonceRequest
	hash        [32]byte
	owner       address.Record
	account     evm.NonceAccount
	observation evm.AccountState
	observedAt  time.Time
	replay      bool
}

func (NoncePreparation) MarshalJSON() ([]byte, error)   { return nil, core.ErrInvalidMessageEncoding }
func (NoncePreparation) MarshalText() ([]byte, error)   { return nil, core.ErrInvalidMessageEncoding }
func (NoncePreparation) MarshalBinary() ([]byte, error) { return nil, core.ErrInvalidMessageEncoding }
func (NoncePreparation) GobEncode() ([]byte, error)     { return nil, core.ErrInvalidMessageEncoding }
func (NoncePreparation) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("NoncePreparation{internal}"))
}
func (NoncePreparation) LogValue() slog.Value { return slog.StringValue("NoncePreparation{internal}") }

func nonceRef(q NonceRequest) evm.NonceLeaseRef {
	return evm.NonceLeaseRef{Wallet: q.Job.Ref.Wallet, RequestID: q.Job.Ref.RequestID}
}
func bindingOf(a address.Record) chain.PlanBinding { return a.PlanBinding() }

func nonceSource(tx ports.TxPorts, q NonceRequest) (address.Record, evm.NonceAccount, error) {
	ctx := tx.Context()
	j := q.Job
	instance, e := tx.Instances().Get(ctx, j.Ref.Wallet.InstanceID)
	if e != nil {
		return address.Record{}, evm.NonceAccount{}, e
	}
	if instance.NodeRole != core.RoleLocal || instance.State != core.InstanceInitialized || instance.Environment != j.Ref.Environment {
		return address.Record{}, evm.NonceAccount{}, core.ErrScopeMismatch
	}
	wallet, e := tx.Wallets().Get(ctx, j.Ref.Wallet)
	if e != nil {
		return address.Record{}, evm.NonceAccount{}, e
	}
	if (wallet.Mode != core.WalletLocalHD && wallet.Mode != core.WalletMPC2of2) || wallet.State != core.WalletActive {
		return address.Record{}, evm.NonceAccount{}, core.ErrInvalidTransition
	}
	owner, e := tx.Addresses().Get(ctx, address.Ref{Wallet: j.Ref.Wallet, AddressID: j.Binding.AddressID})
	if e != nil {
		return address.Record{}, evm.NonceAccount{}, e
	}
	if bindingOf(owner) != j.Binding {
		return address.Record{}, evm.NonceAccount{}, core.ErrScopeMismatch
	}
	a, e := evm.ParseCanonicalAddress(owner.NormalizedAddress)
	if e != nil {
		return address.Record{}, evm.NonceAccount{}, core.ErrStorageFailure
	}
	unique, e := tx.Addresses().FindByAddress(ctx, instance.ID, owner.Scope.Selection.Chain, owner.NormalizedAddress)
	if e != nil {
		return address.Record{}, evm.NonceAccount{}, e
	}
	if unique != owner {
		return address.Record{}, evm.NonceAccount{}, core.ErrScopeMismatch
	}
	return owner, evm.NonceAccount{InstanceID: instance.ID, Environment: instance.Environment, Chain: owner.Scope.Selection.Chain, Address: a}, nil
}
func matchesNonceRequest(l evm.NonceLease, q NonceRequest, hash [32]byte) bool {
	return l.Ref == nonceRef(q) && l.RequestHash == hash && l.PlanVersion == q.PlanVersion && l.AddressID == q.Job.Binding.AddressID && l.Account.Environment == q.Job.Ref.Environment && l.Account.Chain == q.Job.Binding.Selection.Chain
}

// Prepare reads trusted state in a short transaction, then does RPC outside it.
// It never consumes a number. A committed exact retry needs no RPC at all.
func (s *EVMNonceCoordinator) Prepare(ctx context.Context, q NonceRequest) (*NoncePreparation, error) {
	if s == nil || ctx == nil || q.Validate() != nil {
		return nil, core.ErrInvalidArgument
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if q.Job.Binding.Selection != s.selection || s.rpc.Selection() != s.selection {
		return nil, core.ErrScopeMismatch
	}
	p := &NoncePreparation{service: s, request: q, hash: nonceRequestHash(q)}
	e := s.store.WithinTransaction(ctx, func(tx ports.TxPorts) error {
		old, e := tx.Nonces().Get(tx.Context(), nonceRef(q))
		if e == nil {
			if !matchesNonceRequest(old, q, p.hash) {
				return core.ErrIdempotencyConflict
			}
			p.replay = true
			return nil
		}
		if !errors.Is(e, core.ErrNotFound) {
			return e
		}
		p.owner, p.account, e = nonceSource(tx, q)
		return e
	})
	if e != nil {
		return nil, e
	}
	if p.replay {
		return p, nil
	}
	p.observedAt = s.now()
	if !core.ValidTime(p.observedAt) {
		return nil, core.ErrInvalidArgument
	}
	rpcCtx, cancel := context.WithTimeout(ctx, nonceObservationTTL)
	defer cancel()
	head, e := s.rpc.Header(rpcCtx, evm.BlockRequest{Tag: evm.BlockLatest})
	if e != nil {
		return nil, e
	}
	if head.Validate() != nil {
		return nil, evm.ErrRPCResponse
	}
	p.observation, e = s.rpc.Account(rpcCtx, p.account.Address, head.Reference.Number)
	if e != nil {
		return nil, e
	}
	if err := rpcCtx.Err(); err != nil {
		return nil, err
	}
	if s.rpc.Selection() != s.selection || p.observation.At != head.Reference || p.observation.PendingNonce < p.observation.ConfirmedNonce {
		return nil, evm.ErrRPCResponse
	}
	now := s.now()
	if !core.ValidTime(now) || now.Before(p.observedAt) || now.Sub(p.observedAt) > nonceObservationTTL {
		return nil, evm.ErrRPCUnavailable
	}
	return p, nil
}

// Lease applies within the caller's final transaction. maxOutstanding is trusted
// server policy input (policy evaluation is a later item), not a client field.
// Caller must commit Job/Plan/Lease/Event and publish only after UOW success.
// Outstanding remains conservative until finalized settlement is implemented.
func (s *EVMNonceCoordinator) Lease(tx ports.TxPorts, p *NoncePreparation, maxOutstanding uint64) (evm.NonceLease, error) {
	if s == nil || tx == nil || p == nil || p.service != s || maxOutstanding == 0 || maxOutstanding > core.MaxVersion {
		return evm.NonceLease{}, core.ErrInvalidArgument
	}
	ctx := tx.Context()
	if e := ctx.Err(); e != nil {
		return evm.NonceLease{}, e
	}
	old, e := tx.Nonces().Get(ctx, nonceRef(p.request))
	if e == nil {
		if !matchesNonceRequest(old, p.request, p.hash) {
			return evm.NonceLease{}, core.ErrIdempotencyConflict
		}
		return old, nil
	}
	if !errors.Is(e, core.ErrNotFound) {
		return evm.NonceLease{}, e
	}
	if p.replay {
		return evm.NonceLease{}, core.ErrStorageFailure
	}
	now := s.now()
	if !core.ValidTime(now) || now.Before(p.observedAt) || now.Sub(p.observedAt) > nonceObservationTTL {
		return evm.NonceLease{}, evm.ErrRPCUnavailable
	}
	if s.rpc.Selection() != s.selection {
		return evm.NonceLease{}, core.ErrScopeMismatch
	}
	owner, account, e := nonceSource(tx, p.request)
	if e != nil {
		return evm.NonceLease{}, e
	}
	if owner != p.owner || account != p.account {
		return evm.NonceLease{}, core.ErrScopeMismatch
	}
	cursor, e := tx.Nonces().Cursor(ctx, account)
	if e != nil {
		return evm.NonceLease{}, e
	}
	if cursor.Outstanding >= maxOutstanding {
		return evm.NonceLease{}, core.ErrInvalidTransition
	}
	selection, e := tx.Nonces().Select(ctx, account, p.observation.ConfirmedNonce, p.observation.PendingNonce)
	if e != nil {
		return evm.NonceLease{}, e
	}
	result := evm.NonceLease{Ref: nonceRef(p.request), Account: account, AddressID: owner.Ref.AddressID, PlanVersion: p.request.PlanVersion, RequestHash: p.hash, Nonce: selection.Nonce, Generation: selection.Generation, State: evm.NonceAllocated, Version: 1, ObservedBlock: p.observation.At, ConfirmedNonce: p.observation.ConfirmedNonce, PendingNonce: p.observation.PendingNonce, ObservedAt: p.observedAt, CreatedAt: now}
	if e = tx.Nonces().Create(ctx, cursor, result); e != nil {
		return evm.NonceLease{}, e
	}
	return result, nil
}
