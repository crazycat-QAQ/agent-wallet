package pairing

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/audit"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/management"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/outbox"
	variant "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/replacement"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/signing"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

func (n *TaskParticipant) PublishSign(ctx context.Context, ref job.JobRef) (job.Job, error) {
	l, e := n.lease(ctx)
	if e != nil {
		return job.Job{}, e
	}
	return n.PublishCheckpoint(ctx, ref, l)
}
func (n *TaskParticipant) PublishCheckpoint(ctx context.Context, ref job.JobRef, l secret.InstanceUnlockLease) (out job.Job, err error) {
	s := n.s
	err = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		var e error
		out, e = n.LocalSignJob(tx.Context(), tx, ref)
		return e
	})
	if err != nil || out.State == job.Signed {
		return out, err
	}
	payload, e := n.SignedPayload(ctx, ref.Wallet, ref.RequestID)
	if e != nil {
		return out, e
	}
	hash, e := payload.ExpectedTxHash().Bytes32()
	if e != nil {
		return out, e
	}
	a, e := s.d.BeginSpendAudit(ctx, l)
	if e != nil {
		return out, e
	}
	defer a.Close()
	err = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		cp, e := tx.MPCSessions().Commitment(c, ref.Wallet, ref.RequestID)
		if e != nil {
			return e
		}
		signedEvent := "mgmt-signed-"
		_, e = tx.Transactions().GetJob(c, ref)
		if errors.Is(e, core.ErrNotFound) {
			_, e = tx.Replacements().CompleteMPC(c, ref, s.d.Now().UTC())
			if e != nil {
				return e
			}
			out, e = n.LocalSignJob(c, tx, ref)
			signedEvent = "variant-signed-"
		} else if e == nil {
			out, e = tx.Transactions().CompleteMPC(c, ref, cp, signing.MPCAttemptID(ref.RequestID), s.d.Now().UTC())
		}
		if e != nil {
			return e
		}
		chain := audit.Chain{Wallet: ref.Wallet, Environment: ref.Environment, Actor: core.RoleLocal}
		for _, fact := range []struct {
			prefix string
			kind   audit.Kind
			hash   [32]byte
		}{{signedEvent, audit.Signed, cp.SignatureHash}, {"mgmt-txhash-", audit.SignedPayloadStored, hash}} {
			id := model.Event(fact.prefix, core.OperationID(ref.RequestID)).ID(ref.Wallet)
			if e = a.Append(c, tx, audit.Request{Chain: chain, EventID: id, Fact: audit.Fact{Kind: fact.kind, SubjectID: ref.RequestID, StateHash: fact.hash, Version: out.Version}}); e != nil {
				return e
			}
			if e = tx.Outbox().Enqueue(c, chain, id, []outbox.Destination{{ID: "local-events", Kind: outbox.CLI}}, s.d.Now()); e != nil {
				return e
			}
		}
		return nil
	})
	return
}

func (n *TaskParticipant) LocalSignJob(c context.Context, tx storage.TxPorts, ref job.JobRef) (job.Job, error) {
	j, e := tx.Transactions().GetJob(c, ref)
	if !errors.Is(e, core.ErrNotFound) {
		return j, e
	}
	r, e := tx.Replacements().Get(c, ref)
	if e != nil {
		return j, e
	}
	if r.Request.Proof.Agent == nil || r.Confirmation == nil {
		return j, core.ErrAuthorizationDenied
	}
	receipt, e := n.signReceipt(c, tx, ref.RequestID)
	if e != nil {
		return j, e
	}
	var g SignAuthorization
	if json.Unmarshal(receipt.Body.Payload, &g) != nil || g.Variant == nil || g.Variant.Parent != r.Request.Body.Source.RequestID || g.Entry.Plan.Hash != r.PlanHash || g.Entry.ProofHash != r.ConfirmationHash {
		return j, core.ErrScopeMismatch
	}
	j.Ref = ref
	j.Agent = job.AgentBinding{Credential: identity.AgentCredentialRef{Wallet: ref.Wallet, AgentID: g.Agent.AgentID, CredentialVersion: g.Agent.CredentialVersion}, BindingVersion: g.Agent.BindingVersion, KeyID: g.Agent.Key.KeyID}
	j.Version = r.Version
	j.Plan.Hash = r.PlanHash
	j.State = job.AgentConfirmed
	if r.State == variant.Exposed || r.State == variant.Settled {
		cp, e := tx.MPCSessions().Commitment(c, ref.Wallet, ref.RequestID)
		if e != nil {
			return j, e
		}
		if cp.PlanHash != r.PlanHash {
			return j, core.ErrScopeMismatch
		}
		j.Result = job.SigningResult{ID: cp.LogicalKey, Hash: cp.SignatureHash}
		j.State = job.Signed
		j.Attempt.ID = signing.MPCAttemptID(ref.RequestID)
	}
	return j, nil
}
