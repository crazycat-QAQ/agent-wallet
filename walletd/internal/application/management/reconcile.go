package management

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	audit "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/audit"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/management"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	observations "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/reconciliation"
	variant "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/replacement"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

func (s *Service) Reconcile(ctx context.Context, b evm.ReconcileBody, proof identity.SignedAgentRequest) (evm.ReconcileResult, error) {
	return s.reconcileProof(ctx, b, variant.Proof{Agent: &proof})
}
func (s *Service) ReconcileRepairOwner(ctx context.Context, b evm.ReconcileBody, proof identity.SignedOwnerCommand) (evm.ReconcileResult, error) {
	return s.reconcileProof(ctx, b, variant.Proof{Owner: &proof})
}
func (s *Service) reconcileProof(ctx context.Context, b evm.ReconcileBody, proof variant.Proof) (out evm.ReconcileResult, err error) {
	if s == nil || ctx == nil || b.Validate() != nil || b.Ref.Environment != s.d.Environment || b.Ref.Wallet.InstanceID != s.d.Instance || proof.Validate() != nil || proof.Agent != nil && proof.Agent.Message.Request.RequestID != string(b.OperationID) || proof.Owner != nil && proof.Owner.Message.Request.RequestID != string(b.OperationID) {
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
	hash, e := s.d.ReconcileCodec.HashReconcile(b)
	if e != nil {
		return out, e
	}
	action := identity.ActionTransactionReconcile
	if proof.Owner != nil {
		action = identity.ActionOwnerNonceRepairReconcile
	}
	p, e := s.authenticateProof(ctx, proof, action, b.Ref, hash)
	if e != nil {
		return out, e
	}
	// B owns MPC finality for both ordinary jobs and replacements.
	if proof.Agent != nil {
		var mpc bool
		e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
			w, x := tx.Wallets().Get(tx.Context(), b.Ref.Wallet)
			mpc = w.Mode == core.WalletMPC2of2
			return x
		})
		if e != nil {
			return out, e
		}
		if mpc {
			// SyncQuotaDecision obtains the instance lease itself and calls B.
			// Let other commands acquire the management lock during the peer read.
			s.leave()
			locked = false
			return s.reconcileMPC(ctx, b, p, hash)
		}
	}
	guard := reconcileGuard{s: s, b: b, p: p}
	var selection evm.TransactionPlan
	var expected evm.TransactionHash
	e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		if e := guard.CheckReconcile(tx.Context(), tx, b.Ref); e != nil {
			return e
		}
		record, e := tx.Transactions().GetPrepared(tx.Context(), b.Ref)
		if errors.Is(e, core.ErrNotFound) {
			r, x := tx.Replacements().Get(tx.Context(), b.Ref)
			if x != nil {
				return x
			}
			selection = r.Plan
		} else if e != nil {
			return e
		} else {
			selection = record.Plan
		}
		anchor, e := s.readFact(tx.Context(), tx, audit.Chain{Environment: b.Ref.Environment, Wallet: b.Ref.Wallet, Actor: core.RoleLocal}, model.Event("mgmt-txhash-", core.OperationID(b.Ref.RequestID)))
		if e == nil {
			if anchor.Event.Fact.Kind != audit.SignedPayloadStored {
				return core.ErrStorageFailure
			}
			expected = evm.NewTransactionHash(anchor.Event.Fact.StateHash)
		} else if !errors.Is(e, core.ErrNotFound) {
			return e
		}
		return nil
	})
	if e != nil {
		return out, e
	}
	service := s.d.Reconcilers[selection.Header().Binding.Selection]
	if service == nil {
		return out, core.ErrAuthorizationUnavailable
	}
	if s.instance.Validate() != nil {
		return out, core.ErrInstanceSealed
	}
	ss, e := s.begin(ctx)
	if e != nil {
		return out, e
	}
	defer ss.close()
	guard.ss = ss
	_, e = s.d.Replay.Execute(ctx, p, identity.ReplayExecution{OperationID: b.OperationID, BodyType: proof.Header().BodyType, BodyHash: hash}, func(c context.Context, tx storage.TxPorts, _ core.OperationRef) ([]byte, error) {
		if e := guard.CheckReconcile(c, tx, b.Ref); e != nil {
			return nil, e
		}
		return json.Marshal(struct {
			Operation core.OperationID
			Hash      identity.MessageDigest
		}{b.OperationID, hash})
	})
	if e != nil {
		return out, e
	}
	result, e := service.ReconcileObserved(ctx, s.instance, b.Ref, expected, guard)
	if e != nil {
		return out, e
	}
	out.Reason = result.Blocker.Reason
	out.NextAction = result.Blocker.Action
	out.RecoveryRequired = result.Blocker.AppendBlocked
	e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		if e := guard.CheckReconcile(tx.Context(), tx, b.Ref); e != nil {
			return e
		}
		j, e := tx.Transactions().GetJob(tx.Context(), b.Ref)
		if errors.Is(e, core.ErrNotFound) {
			r, x := tx.Replacements().Get(tx.Context(), b.Ref)
			if x != nil {
				return x
			}
			out.Transaction, x = s.variantView(tx.Context(), tx, r)
			return x
		}
		if e != nil {
			return e
		}
		out.Transaction, e = s.transactionView(tx.Context(), tx, j)
		return e
	})
	if e != nil {
		return evm.ReconcileResult{}, e
	}
	return out, nil
}

func (s *Service) reconcileMPC(ctx context.Context, b evm.ReconcileBody, p identity.PrincipalContext, hash identity.MessageDigest) (out evm.ReconcileResult, err error) {
	view := func(tx storage.TxPorts) error {
		c := tx.Context()
		credential, e := s.d.Auth.CurrentAgent(c, tx, p)
		if e != nil {
			return e
		}
		j, e := tx.Transactions().GetJob(c, b.Ref)
		if errors.Is(e, core.ErrNotFound) {
			r, e := tx.Replacements().Get(c, b.Ref)
			if e != nil {
				return e
			}
			if r.PlanHash != b.PlanHash {
				return core.ErrScopeMismatch
			}
			if e = s.checkVariantAgent(c, tx, r, credential); e != nil {
				return e
			}
			out.Transaction, e = s.variantView(c, tx, r)
			return e
		}
		if e != nil {
			return e
		}
		if !originalAgent(j, p) || j.Plan.Hash != b.PlanHash {
			return core.ErrAuthorizationDenied
		}
		out.Transaction, e = s.transactionView(c, tx, j)
		return e
	}
	_, err = s.d.Replay.Execute(ctx, p, identity.ReplayExecution{OperationID: b.OperationID, BodyType: "transaction.reconcile.v1", BodyHash: hash}, func(_ context.Context, tx storage.TxPorts, _ core.OperationRef) ([]byte, error) {
		if e := view(tx); e != nil {
			return nil, e
		}
		return json.Marshal(struct {
			Operation core.OperationID
			Hash      identity.MessageDigest
		}{b.OperationID, hash})
	})
	if err != nil {
		return evm.ReconcileResult{}, err
	}
	if err = s.d.Store.WithinTransaction(ctx, view); err != nil {
		return evm.ReconcileResult{}, err
	}
	confirmed := out.Transaction.State == string(job.AgentConfirmed) || out.Transaction.State == string(variant.Confirmed)
	if confirmed && out.Transaction.QuotaState == "NONE" {
		participant := s.TaskParticipant()
		_, state := participant.PeerWalletLease(ctx, b.Ref.Wallet, b.Ref.RequestID)
		if state == "RESERVATION_RECORDED" {
			if err = participant.RecoverReservation(ctx, b.Ref); err != nil {
				return evm.ReconcileResult{}, err
			}
			if err = s.d.Store.WithinTransaction(ctx, view); err != nil {
				return evm.ReconcileResult{}, err
			}
		}
	}
	// A session interruption can leave the outcome unknown even after B has
	// closed it. The existing authorization mirror identifies the original
	// session, so this read needs no new reservation or signing round.
	switch out.Transaction.QuotaState {
	case string(quota.Reserved), string(quota.Exposed), "UNKNOWN":
		if err = s.TaskParticipant().SyncQuotaDecision(ctx, b.Ref); err != nil {
			return evm.ReconcileResult{}, err
		}
		err = s.d.Store.WithinTransaction(ctx, view)
	}
	return out, err
}

type reconcileGuard struct {
	s  *Service
	b  evm.ReconcileBody
	p  identity.PrincipalContext
	ss sessions
}

func (g reconcileGuard) CheckReconcile(ctx context.Context, tx storage.TxPorts, ref job.JobRef) error {
	if ref != g.b.Ref {
		return core.ErrScopeMismatch
	}
	j, e := tx.Transactions().GetJob(ctx, ref)
	if errors.Is(e, core.ErrNotFound) {
		r, x := tx.Replacements().Get(ctx, ref)
		if x != nil {
			return x
		}
		if r.PlanHash != g.b.PlanHash {
			return core.ErrScopeMismatch
		}
		if x = g.s.checkVariantPrincipal(ctx, tx, r, g.p); x != nil {
			return x
		}
		_, x = tx.Replacements().Certificate(ctx, ref, "EXPOSURE")
		return x
	}
	if e != nil {
		return e
	}
	if g.p.PrincipalType() != identity.PrincipalAgent {
		return core.ErrAuthorizationDenied
	}
	if _, e = g.s.d.Auth.CurrentAgent(ctx, tx, g.p); e != nil {
		return e
	}
	if !originalAgent(j, g.p) || j.Plan.Hash != g.b.PlanHash || j.Attempt.ID == "" {
		return core.ErrAuthorizationDenied
	}
	_, e = tx.Quota().Exposure(ctx, ref)
	return e
}
func (g reconcileGuard) RecordObservation(ctx context.Context, tx storage.TxPorts, o observations.Observation) error {
	hash, e := g.s.d.ChainObservations.HashObservation(o)
	if e != nil {
		return e
	}
	id := core.OperationID("observed-" + hex.EncodeToString(hash[:]))
	return transactionRecorder{g.s, g.ss}.record(ctx, tx, g.b.Ref, model.Event("chain-observed-", id), audit.ChainObserved, o.Slot.Generation, hash)
}
