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
	variant "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/replacement"
	metadata "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/storage"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"slices"
)

func (s *Service) variantView(ctx context.Context, tx storage.TxPorts, r variant.Record) (out evm.TransactionView, err error) {
	w, e := tx.Wallets().Get(ctx, r.Ref.Wallet)
	if e != nil {
		return out, e
	}
	return s.variantViewForWallet(ctx, tx, r, w)
}
func (s *Service) variantViewForWallet(ctx context.Context, tx storage.TxPorts, r variant.Record, w metadata.WalletMetadata) (out evm.TransactionView, err error) {
	if w.Ref != r.Ref.Wallet {
		return out, core.ErrScopeMismatch
	}
	state := string(r.State)
	marker, e := s.variantSigned(ctx, tx, r)
	if e == nil {
		state = "SIGNED"
	} else if !errors.Is(e, core.ErrNotFound) {
		return out, e
	} else if r.State == variant.Exposed {
		state = "SIGNATURE_UNKNOWN"
	}
	out = evm.TransactionView{RequestID: r.Ref.RequestID, State: state, Version: r.Version, WalletState: w.State, PlanHash: "0x" + hex.EncodeToString(r.PlanHash[:]), Nonce: r.Slot.Nonce, Generation: r.Slot.Generation, QuotaState: "NONE", ChainState: "NOT_OBSERVED", ExecutionStatus: "UNRESOLVED", Kind: string(r.Request.Body.Kind), AnchorID: r.Anchor.RequestID, OwnsSlot: r.OwnsSlot}
	out.From, e = r.Slot.Account.Address.Hex()
	if e != nil {
		return out, e
	}
	out.ChainID = r.Slot.Account.Chain.Reference
	if marker.Event.EventID != "" {
		v, e := s.readFact(ctx, tx, audit.Chain{Environment: r.Ref.Environment, Wallet: r.Ref.Wallet, Actor: core.RoleLocal}, model.Event("mgmt-txhash-", core.OperationID(r.Ref.RequestID)))
		if e != nil {
			return out, e
		}
		if v.Event.Fact.Kind != audit.SignedPayloadStored || v.Event.Fact.Version != 5 {
			return out, core.ErrStorageFailure
		}
		out.TransactionHash = "0x" + hex.EncodeToString(v.Event.Fact.StateHash[:])
	}
	if w.Mode == core.WalletMPC2of2 {
		if marker.Event.EventID != "" {
			j, e := s.TaskParticipant().LocalSignJob(ctx, tx, r.Ref)
			if e != nil {
				return out, e
			}
			out.Attempt = j.Attempt.ID
			out.QuotaState = "EXPOSURE_LOCKED"
		} else if r.Confirmation != nil {
			if e := pendingMPCStatus(ctx, tx, r.Ref, &out); e != nil {
				return out, e
			}
		}
	} else {
		entry, e := tx.Quota().Get(ctx, r.Ref)
		if e == nil {
			if e = tx.Quota().Verify(ctx, r.Ref); e != nil {
				return out, e
			}
			out.QuotaState = string(entry.State)
			out.ReservedFeeWei, _ = entry.EVM.MaximumGasCost.Decimal()
		} else if !errors.Is(e, core.ErrNotFound) {
			return out, e
		}
		cert, e := tx.Replacements().Certificate(ctx, r.Ref, "EXPOSURE")
		if e == nil {
			out.Attempt = cert.Body.AttemptID
		} else if !errors.Is(e, core.ErrNotFound) {
			return out, e
		}
	}
	report, e := tx.Observations().LatestReport(ctx, r.Ref)
	if e == nil {
		out.ClientBroadcast = string(report.Request.Body.Outcome)
	} else if !errors.Is(e, core.ErrNotFound) {
		return out, e
	}
	if w.Mode == core.WalletMPC2of2 {
		e := applyMPCClose(ctx, tx, r.Ref, r.PlanHash, &out)
		return out, e
	}
	return localChainView(ctx, tx, r.Ref, r.Slot.Account, r.Anchor, out)
}
func (s *Service) ReadOwnerTransaction(ctx context.Context, b evm.QueryBody, proof identity.SignedOwnerCommand) (out evm.QueryResult, err error) {
	if s == nil || ctx == nil || b.Validate() != nil || b.Action != identity.ActionOwnerTransactionRead || b.RequestID == "" || proof.Message.Request.RequestID != string(b.OperationID) {
		return out, core.ErrInvalidArgument
	}
	if e := s.enter(ctx); e != nil {
		return out, e
	}
	defer s.leave()
	hash, e := s.d.Queries.HashQuery(b)
	if e != nil {
		return out, e
	}
	ref := job.JobRef{Environment: b.Environment, Wallet: b.Wallet, RequestID: b.RequestID}
	p, e := s.authenticateProof(ctx, variant.Proof{Owner: &proof}, identity.ActionOwnerTransactionRead, ref, hash)
	if e != nil {
		return out, e
	}
	if b.GrantID != "" {
		if !remoteIDs(proof, string(b.OperationID)) || proof.Message.CommandSequence != 1 || proof.Message.PreviousCommandHash != (identity.MessageDigest{}) {
			return out, core.ErrScopeMismatch
		}
	} else {
		_, e = s.d.Replay.Execute(ctx, p, identity.ReplayExecution{OperationID: b.OperationID, BodyType: proof.Message.Header.BodyType, BodyHash: hash}, func(c context.Context, tx storage.TxPorts, _ core.OperationRef) ([]byte, error) {
			if _, e := s.d.Auth.CurrentOwner(c, tx, p); e != nil {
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
	}
	out.WalletID = b.Wallet.WalletID
	e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		if _, e := s.d.Auth.CurrentOwner(c, tx, p); e != nil {
			return e
		}
		if b.GrantID != "" {
			return s.readCancelGrant(c, tx, b, ref, &out)
		}
		return s.ownerPlan(c, tx, ref, &out)
	})
	if e != nil {
		return evm.QueryResult{}, e
	}
	return out, nil
}

func (s *Service) ownerPlan(c context.Context, tx storage.TxPorts, ref job.JobRef, out *evm.QueryResult) error {
	j, e := tx.Transactions().GetJob(c, ref)
	if e == nil {
		view, e := s.transactionView(c, tx, j)
		if e != nil {
			return e
		}
		out.Transaction = &view
		out.SourceAgent = publicAgent(j.Agent)
		out.SourceCanCancel, e = s.agentMayCancel(c, tx, j.Agent)
		if e != nil {
			return e
		}
		record, e := tx.Transactions().GetPrepared(c, ref)
		if e != nil {
			return e
		}
		out.Plan, e = s.d.Plans.EncodePlan(record.Plan)
		return e
	}
	if !errors.Is(e, core.ErrNotFound) {
		return e
	}
	r, e := tx.Replacements().Get(c, ref)
	if e != nil {
		return e
	}
	view, e := s.variantView(c, tx, r)
	if e != nil {
		return e
	}
	out.Transaction = &view
	binding, e := tx.Replacements().SourceAgent(c, r)
	if e != nil {
		return e
	}
	if binding != nil {
		out.SourceAgent = publicAgent(*binding)
		out.SourceCanCancel, e = s.agentMayCancel(c, tx, *binding)
		if e != nil {
			return e
		}
	}
	out.Plan, e = s.d.Plans.EncodePlan(r.Plan)
	return e
}

func publicAgent(a job.AgentBinding) *evm.SourceAgentView {
	return &evm.SourceAgentView{AgentID: a.Credential.AgentID, Credential: uint64(a.Credential.CredentialVersion), Binding: uint64(a.BindingVersion), KeyID: hex.EncodeToString(a.KeyID[:])}
}

func (s *Service) readCancelGrant(c context.Context, tx storage.TxPorts, b evm.QueryBody, ref job.JobRef, out *evm.QueryResult) error {
	g, e := tx.Replacements().Grant(c, ref.Wallet, b.GrantID)
	if e != nil {
		return e
	}
	if g.Hash != b.GrantHash || g.Body.Source != ref || g.Body.Kind != variant.Cancel || g.Body.Agent == nil {
		return core.ErrScopeMismatch
	}
	anchor := evm.NonceLeaseRef{Wallet: ref.Wallet, RequestID: ref.RequestID}
	group, e := tx.Replacements().ForSlot(c, anchor, g.Body.Generation)
	if e != nil {
		return e
	}
	used := uint64(0)
	for _, v := range group {
		if v.Request.Body.GrantHash == g.Hash {
			used++
		}
	}
	state := "REGISTERED"
	switch {
	case s.d.Now().UnixMilli() >= int64(g.Body.ExpiresAt):
		state = "EXPIRED"
	case used >= g.Body.MaxVariants:
		state = "EXHAUSTED"
	}
	if state == "REGISTERED" {
		if e := s.ownerPlan(c, tx, ref, out); e != nil {
			return e
		}
		view := out.Transaction
		binding := *g.Body.Agent
		owner, e := tx.Identity().GetActiveOwner(c, ref.Wallet.InstanceID)
		if e != nil {
			return e
		}
		sourceMatches := out.SourceAgent != nil && *out.SourceAgent == *publicAgent(binding)
		switch {
		case view.NonceFinalized || view.RecoveryRequired:
			state = "SLOT_CLOSED"
		case !sourceMatches || !out.SourceCanCancel || owner.Key.KeyID != g.Proof.Message.Header.KeyID || core.StateVersion(owner.Ref.CredentialVersion) != g.Proof.Message.Header.CredentialVersion:
			state = "INACTIVE"
		}
	}
	out.Grant = &evm.GrantView{ID: g.Body.GrantID, Hash: g.Hash, State: state, Expires: uint64(g.Body.ExpiresAt), Used: used, Limit: g.Body.MaxVariants}
	return nil
}

func (s *Service) agentMayCancel(c context.Context, tx storage.TxPorts, binding job.AgentBinding) (bool, error) {
	w, e := tx.Wallets().Get(c, binding.Credential.Wallet)
	if e != nil {
		return false, e
	}
	var agent identity.AgentCredential
	if w.Mode == core.WalletMPC2of2 {
		if s.d.Pairings == nil {
			return false, nil
		}
		agent, e = s.d.Pairings.MPCTransactionAgent(c, tx, binding.Credential)
	} else {
		agent, e = tx.Identity().GetActiveAgent(c, binding.Credential.Wallet)
		if e == nil {
			manifest, x := s.localAgentPolicy(c, tx, binding.Credential.Wallet, agent)
			if x != nil {
				e = x
			} else if now := identity.MessageTime(s.d.Now().UnixMilli()); now < manifest.NotBefore || now >= manifest.ExpiresAt {
				e = core.ErrAuthorizationDenied
			}
		}
	}
	if e != nil && !errors.Is(e, core.ErrAuthenticationFailed) && !errors.Is(e, core.ErrAuthorizationDenied) && !errors.Is(e, core.ErrNotFound) {
		return false, e
	}
	active := e == nil && agent.Status == identity.CredentialActive && agent.Ref == binding.Credential &&
		agent.BindingVersion == binding.BindingVersion && agent.Key.KeyID == binding.KeyID
	scopes := slices.Contains(agent.Scopes, string(identity.ActionNonceRepairPrepare)) && slices.Contains(agent.Scopes, string(identity.ActionTransactionConfirm))
	return active && scopes, nil
}
