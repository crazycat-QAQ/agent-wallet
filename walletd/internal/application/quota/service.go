package quota

import (
	"bytes"
	"context"
	"errors"
	auditapp "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/audit"
	journalapp "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/journal"
	transactionapp "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/transaction"
	audit "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/audit"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	outbox "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/outbox"
	policy "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/policy"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	secret "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	evmports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/evm"
	protocol "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"slices"
	"time"
)

type Runtime interface {
	BeginQuota(context.Context, secret.InstanceUnlockLease) (Session, error)
}
type Session interface {
	Identity() model.Authority
	SignAuthorization(context.Context, storage.TxPorts, model.AuthorizationReceipt) (model.SignedAuthorization, error)
	Close()
}
type PolicyEvaluator interface {
	EvaluateInTransaction(context.Context, storage.TxPorts, job.JobRef) (policy.Decision, error)
}
type ExposureRuntime interface {
	BeginExposure(context.Context, secret.InstanceUnlockLease) (ExposureSession, error)
}
type ExposureSession interface {
	Identity() model.Authority
	SignExposure(context.Context, storage.TxPorts, model.ExposureReceipt) (model.SignedExposure, error)
	Close()
}
type GatePolicyEvaluator interface {
	EvaluateForGateInTransaction(context.Context, storage.TxPorts, job.JobRef, string) (policy.Decision, error)
}
type Dependencies struct {
	Networks        evm.Networks
	ExposureRuntime ExposureRuntime
	Exposures       protocol.ExposureCodec
	Settlements     protocol.SettlementCodec
	Unsigned        evmports.EIP1559UnsignedCodec
	Evidence        evmports.ChainEvidenceVerifier
	Store           storage.UnitOfWork
	Policy          PolicyEvaluator
	Runtime         Runtime
	Codec           protocol.AuthorizationCodec
	IdentityCodec   protocol.CanonicalCodec
	Audit           *auditapp.Service
	AuditRuntime    auditapp.Runtime
	Journal         *journalapp.Service
	JournalRuntime  journalapp.Runtime
	Destinations    []outbox.Destination
	Lifetime        time.Duration
	Now             func() time.Time
}
type Service struct {
	d      Dependencies
	serial chan struct{}
}

func New(d Dependencies) (*Service, error) {
	if d.ExposureRuntime == nil || d.Exposures == nil || d.Settlements == nil || d.Unsigned == nil || d.Store == nil || d.Policy == nil || d.Runtime == nil || d.Codec == nil || d.IdentityCodec == nil || d.Audit == nil || d.AuditRuntime == nil || d.Journal == nil || d.JournalRuntime == nil || d.Now == nil || d.Lifetime < time.Second || d.Lifetime > 15*time.Minute || len(d.Destinations) == 0 || len(d.Destinations) > 32 {
		return nil, core.ErrInvalidArgument
	}
	seen := map[string]bool{}
	for _, v := range d.Destinations {
		if v.Validate() != nil || seen[v.ID] {
			return nil, core.ErrInvalidArgument
		}
		seen[v.ID] = true
	}
	d.Destinations = slices.Clone(d.Destinations)
	return &Service{d: d, serial: make(chan struct{}, 1)}, nil
}

type sessions struct {
	a auditapp.Session
	j journalapp.Session
	q Session
}

func (s sessions) close() {
	if s.q != nil {
		s.q.Close()
	}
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
	if err != nil {
		return
	}
	out.q, err = s.d.Runtime.BeginQuota(ctx, lease)
	return
}
func verifiedSnapshot(ctx context.Context, tx storage.TxPorts, scope model.Scope) (model.Snapshot, error) {
	snap, e := tx.Quota().Snapshot(ctx, scope)
	if e != nil {
		return model.Snapshot{}, e
	}
	for _, v := range snap.Entries {
		if e := tx.Quota().Verify(ctx, v.Ref); e != nil {
			return model.Snapshot{}, e
		}
	}

	return snap, nil
}
func intentProofHash(raw []byte) [32]byte {
	return identity.ProofDigest(identity.DomainAgentRequest, raw)
}
func (s *Service) record(ctx context.Context, tx storage.TxPorts, sessions sessions, ref job.JobRef, kind audit.Kind, event string, version core.StateVersion, hash [32]byte, critical bool) error {
	c := audit.Chain{Environment: ref.Environment, Wallet: ref.Wallet, Actor: core.RoleLocal}
	if _, e := s.d.Audit.Append(ctx, tx, sessions.a, audit.Request{Chain: c, EventID: model.EventID(ref, event), Fact: audit.Fact{Kind: kind, SubjectID: ref.RequestID, Version: version, StateHash: hash}}); e != nil {
		return e
	}
	if e := tx.Outbox().Enqueue(ctx, c, model.EventID(ref, event), s.d.Destinations, s.d.Now()); e != nil {
		return e
	}
	if critical {
		_, e := s.d.Journal.Append(ctx, tx, sessions.j, c, model.EventID(ref, event))
		return e
	}
	return nil
}

// Reserve is internal server composition: the only business input is an original
// JobRef. It re-verifies persisted signed facts and current policy in its UOW.
func (s *Service) Reserve(ctx context.Context, lease secret.InstanceUnlockLease, ref job.JobRef) (out model.SignedAuthorization, err error) {
	defer func() {
		if recover() != nil {
			err = core.ErrAuthorizationUnavailable
		}
		if err != nil {
			out = model.SignedAuthorization{}
		}
	}()
	if s == nil || ctx == nil || lease.Validate() != nil || ref.Validate() != nil || lease.InstanceID != ref.Wallet.InstanceID {
		return out, core.ErrInvalidArgument
	}
	if e := s.enter(ctx); e != nil {
		return out, e
	}
	defer s.leave()
	ss, e := s.begin(ctx, lease)
	if e != nil {
		return out, e
	}
	defer ss.close()
	err = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		d, e := s.d.Policy.EvaluateInTransaction(c, tx, ref)
		if e != nil {
			return e
		}
		if !d.PassedStaticRules() {
			return core.ErrAuthorizationDenied
		}
		now := s.d.Now().UTC()
		if !core.ValidTime(now) || now.Before(d.EvaluatedAt) {
			return model.Unavailable
		}
		old, e := tx.Quota().Get(c, ref)
		if e == nil {
			if old.State != model.Reserved || !now.Before(old.ValidUntil) || old.Plan != d.Plan || old.PolicyHash != d.Policy.Head.Hash || old.ProofHash != d.ConfirmationProofHash || !model.SameUsage(old.EVM, d.EVM.Rules.Usage) {
				return core.ErrInvalidTransition
			}
			out, e = tx.Quota().Authorization(c, ref)
			return e
		}
		if !errors.Is(e, core.ErrNotFound) {
			return e
		}
		p, e := tx.Transactions().GetPrepared(c, ref)
		if e != nil {
			return e
		}
		currentPolicy, e := tx.Policies().GetCurrent(c, ref.Wallet)
		if e != nil {
			return e
		}
		f := currentPolicy.Signed.Manifest.Fields()
		until := now.Add(s.d.Lifetime)
		if p.Plan.Parameters().FeeContract == evm.AdditiveEstimateV1 {
			if expiry := p.Plan.Parameters().Quote.ExpiresAt(); expiry.Before(until) {
				until = expiry
			}
		}
		policyUntil := time.UnixMilli(int64(f.ExpiresAt)).UTC()
		if policyUntil.Before(until) {
			until = policyUntil
		}
		if !p.ValidUntil.IsZero() && p.ValidUntil.Before(until) {
			until = p.ValidUntil
		}
		if !until.After(now) {
			return core.ErrInvalidTransition
		}
		lease, e := tx.Nonces().Get(c, evm.NonceLeaseRef{Wallet: ref.Wallet, RequestID: ref.RequestID})
		if e != nil {
			return e
		}
		nonce, _ := lease.Nonce.Uint64()
		entry := model.Entry{Ref: ref, ID: ref.RequestID, Plan: d.Plan, PolicyVersion: d.Policy.Head.Version, PolicyHash: d.Policy.Head.Hash, ProofHash: d.ConfirmationProofHash, EVM: d.EVM.Rules.Usage.Clone(), Slot: model.Slot{Account: lease.Account, Nonce: nonce, Generation: lease.Generation}, State: model.Reserved, Version: 1, CreatedAt: now, UpdatedAt: now, ValidUntil: until}
		snap, e := verifiedSnapshot(c, tx, model.ScopeOf(ref))
		if e != nil {
			return e
		}
		if e := s.d.Networks.Check(entry.Plan.Binding.Selection, entry.EVM); e != nil {
			return e
		}
		if _, e = model.Assess(f.Rules, snap, entry, now, false); e != nil {
			return e
		}
		raw, e := s.d.IdentityCodec.EncodeSignedAgentRequest(p.Proof)
		if e != nil {
			return e
		}
		receipt := model.AuthorizationReceipt{Version: 1, Kind: "agent", Reservation: entry, IntentProofHash: intentProofHash(raw), RulesHash: d.Policy.RulesHash, Agent: d.Agent, JobVersion: d.JobVersion, AgentRecordVersion: d.AgentRecordVersion, WalletVersion: d.WalletVersion, Sequence: snap.Head.Version + 1, Authority: ss.q.Identity(), CreatedAt: now}
		expected, e := s.d.Codec.EncodeAuthorization(receipt)
		if e != nil {
			return e
		}
		out, e = ss.q.SignAuthorization(c, tx, receipt)
		if e != nil {
			return e
		}
		actual, e := s.d.Codec.EncodeAuthorization(out.Receipt)
		if e != nil || !bytes.Equal(actual, expected) {
			return core.ErrSigningInputMismatch
		}
		if e = tx.Quota().Reserve(c, snap.Head, out); e != nil {
			return e
		}
		hash, e := s.d.Codec.HashSignedAuthorization(out)
		if e != nil {
			return e
		}
		if e = s.record(c, tx, ss, ref, audit.Authorized, "auth", receipt.Sequence, [32]byte(hash), true); e != nil {
			return e
		}
		end := s.d.Now()
		if !core.ValidTime(end) || end.Before(now) || !end.Before(until) {
			return core.ErrInvalidTransition
		}
		return c.Err()
	})
	return
}

// A signed CANCEL/EXPIRE goes through the existing authenticated Replay UOW.
// The repository releases quota with Job/Plan/Nonce. This recorder adds the
// signed audit and durable notification before that same UOW may commit.
func (s *Service) Abort(ctx context.Context, lease secret.InstanceUnlockLease, aborter *transactionapp.EVMAborter, q evm.AbortRequest) (out evm.NonceReleaseCheckpoint, err error) {
	if s == nil || ctx == nil || aborter == nil || q.Validate() != nil || lease.Validate() != nil || lease.InstanceID != q.Body.Ref.Wallet.InstanceID {
		return out, core.ErrInvalidArgument
	}
	if e := s.enter(ctx); e != nil {
		return out, e
	}
	defer s.leave()
	a, e := s.d.AuditRuntime.BeginAudit(ctx, lease)
	if e != nil {
		return out, e
	}
	defer a.Close()
	return aborter.AbortWithAudit(ctx, q, releaseRecorder{s: s, a: a, reason: q.Body.Reason})
}

type releaseRecorder struct {
	s      *Service
	a      auditapp.Session
	reason evm.AbortReason
}

func (r releaseRecorder) RecordRelease(ctx context.Context, tx storage.TxPorts, checkpoint evm.NonceReleaseCheckpoint) error {
	ref := job.JobRef{Environment: r.a.Identity().Environment, Wallet: checkpoint.Lease.Wallet, RequestID: checkpoint.Lease.RequestID}
	w, e := tx.Wallets().Get(ctx, ref.Wallet)
	if e != nil {
		return e
	}
	var entry model.Entry
	if w.Mode == core.WalletLocalHD {
		entry, e = tx.Quota().Get(ctx, ref)
	}
	if w.Mode == core.WalletMPC2of2 || errors.Is(e, core.ErrNotFound) {
		kind := audit.Cancelled
		if r.reason == evm.AbortExpire {
			kind = audit.Expired
		}
		return r.s.record(ctx, tx, sessions{a: r.a}, ref, kind, "release", checkpoint.JobVersion, checkpoint.ProofHash, false)
	}
	if e != nil {
		return e
	}
	if entry.State != model.Released {
		return core.ErrInvalidTransition
	}
	kind := audit.Cancelled
	if r.reason == evm.AbortExpire {
		kind = audit.Expired
	}
	return r.s.record(ctx, tx, sessions{a: r.a}, ref, kind, "release", entry.Version, checkpoint.ProofHash, false)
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
