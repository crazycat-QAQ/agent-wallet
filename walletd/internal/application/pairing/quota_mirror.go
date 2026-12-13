package pairing

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/audit"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/outbox"
	p "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	port "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

func (n *TaskParticipant) PendingQuotaMirrors(ctx context.Context, after string, pageSize int) (refs []job.JobRef, err error) {
	s := n.s
	if s.d.Role != core.RoleLocal {
		return nil, core.ErrScopeMismatch
	}
	l, e := n.lease(ctx)
	if e != nil || l.Validate() != nil {
		return nil, core.ErrInstanceSealed
	}
	err = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		rows, e := tx.Peering().PendingQuotaMirrors(tx.Context(), s.d.Instance, after, uint32(pageSize))
		if e != nil {
			return e
		}
		for _, row := range rows {
			receipt, e := decodeSignedPeerRecord(s.d.PeerCodec, s.d.Identity, row.Body.Payload)
			if e != nil {
				return e
			}
			var a SignAuthorization
			if json.Unmarshal(receipt.Body.Payload, &a) != nil {
				return core.ErrStorageFailure
			}
			ref := a.Entry.Ref
			ref.Wallet.InstanceID = s.d.Instance
			refs = append(refs, ref)
		}
		return nil
	})
	return
}

// The authenticated decision releases A's UNKNOWN key slot. Settlement and
// quota stay on B. Older authorizations can supply the hash-bound plan on demand.
func (n *TaskParticipant) SyncQuotaDecision(ctx context.Context, ref job.JobRef) error {
	s := n.s
	if s.d.Role != core.RoleLocal || ref.Wallet.InstanceID != s.d.Instance || ref.Environment != s.d.Environment {
		return core.ErrScopeMismatch
	}
	dial, ok := s.caller.(port.ResultDialer)
	if !ok {
		return core.ErrAuthorizationUnavailable
	}
	h, e := n.device(ctx)
	if e != nil {
		return e
	}
	defer h.Destroy()
	pair, e := n.signingPair(ctx, h, ref.Wallet)
	if e != nil {
		return e
	}
	d, e := n.SignDescriptor(ctx, ref.RequestID)
	if e != nil {
		return e
	}
	sc := resultScopeFor(d, pair.PairingID)
	if sc.Wallet != string(ref.Wallet.WalletID) {
		return core.ErrScopeMismatch
	}
	remote := string(pair.Devices.Policy.Instance)
	ch, e := dial.DialResult(ctx, pair.PairingID, remote, ref.RequestID)
	if e != nil {
		return e
	}
	defer ch.Close()
	query := resultQuery{Scope: sc, QuotaOnly: true}
	call := func() (p.Result, p.PeerRequest, error) {
		var nonce [16]byte
		if _, e := rand.Read(nonce[:]); e != nil {
			return p.Result{}, p.PeerRequest{}, e
		}
		raw, e := json.Marshal(query)
		if e != nil {
			return p.Result{}, p.PeerRequest{}, e
		}
		now := identity.MessageTime(s.d.Now().UnixMilli())
		return s.callUsing(ctx, ch, h, pair, p.Command{WalletID: ref.Wallet.WalletID, Version: sc.Binding, OperationID: core.OperationID(hex.EncodeToString(nonce[:]))}, p.ResultStatus, raw, now, now+60000)
	}
	res, request, e := call()
	if e != nil {
		return e
	}
	if res.State == "PLAN_REQUIRED" {
		e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
			c := tx.Context()
			plan, ph, e := storage.LocalSignPlan(c, tx, ref)
			if e != nil {
				return e
			}
			if ph != sc.Plan {
				return core.ErrScopeMismatch
			}
			planWire, e := s.d.Plans.EncodePlan(plan)
			query.Plan = base64.StdEncoding.EncodeToString(planWire)
			if e != nil {
				return e
			}
			anchor := evm.NonceLeaseRef{Wallet: ref.Wallet, RequestID: ref.RequestID}
			if r, x := tx.Replacements().Get(c, ref); x == nil {
				anchor = r.Anchor
			} else if !errors.Is(x, core.ErrNotFound) {
				return x
			}
			lease, e := tx.Nonces().Get(c, anchor)
			if e != nil {
				return e
			}
			query.Start = lease.ObservedBlock.Number
			return nil
		})
		if e != nil {
			return e
		}
		res, request, e = call()
		if e != nil {
			return e
		}
	}
	if res.State == "PENDING" {
		return nil
	}
	var rec quota.MPCResolution
	if (res.State != "RELEASED" && res.State != "SETTLED") || json.Unmarshal(res.Payload, &rec) != nil || (res.State == "RELEASED") != (rec.Final == nil) || rec.SessionID != sc.Session || rec.PlanHash != sc.Plan || rec.Ref != (job.JobRef{Wallet: core.WalletRef{InstanceID: pair.Devices.Policy.Instance, WalletID: ref.Wallet.WalletID}, Environment: ref.Environment, RequestID: ref.RequestID}) {
		return core.ErrScopeMismatch
	}
	digest, e := rec.Hash()
	if e != nil {
		return e
	}
	cmd, e := s.d.PeerCodec.EncodePeerCommand(request.Body)
	if e != nil {
		return e
	}
	proof, e := s.d.Identity.EncodeSignedPeerEnvelope(request.Proof)
	if e != nil {
		return e
	}
	payload, e := json.Marshal(struct {
		Resolution               quota.MPCResolution
		Command, Proof, Response []byte
	}{rec, cmd, proof, res.Receipt})
	if e != nil {
		return e
	}
	head := p.Head{Instance: s.d.Instance, Kind: p.QuotaDecision, ID: ref.RequestID}
	witness, e := s.signRecord(ctx, h, head, pair.PairingID, res.State, payload, digest, ref.RequestID)
	if e != nil {
		return e
	}
	lease, e := n.lease(ctx)
	if e != nil {
		return e
	}
	auditor, e := s.d.BeginSpendAudit(ctx, lease)
	if e != nil {
		return e
	}
	defer auditor.Close()
	return s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		if e := s.CheckMPCBinding(c, tx, pair.PairingID, d); e != nil {
			return e
		}
		plan, hash, e := storage.LocalSignPlan(c, tx, ref)
		if e != nil {
			return e
		}
		if hash != rec.PlanHash || plan.Parameters().FeeContract != rec.FeeContract {
			return core.ErrScopeMismatch
		}
		old, e := tx.Peering().Get(c, head.Instance, head.Kind, head.ID)
		if errors.Is(e, core.ErrNotFound) {
			if e = tx.Peering().Append(c, head, witness); e != nil {
				return e
			}
		} else if e != nil {
			return e
		} else if old.Body.SourceHash != digest {
			return core.ErrIdempotencyConflict
		}
		if e = tx.MPCSessions().CloseFromPolicy(c, ref.Wallet, ref.RequestID, sc.Session); e != nil {
			return e
		}
		tag, kind := rec.Event()
		id := quota.EventID(ref, tag)
		chain := audit.Chain{Environment: ref.Environment, Wallet: ref.Wallet, Actor: core.RoleLocal}
		if e = auditor.Append(c, tx, audit.Request{Chain: chain, EventID: id, Fact: audit.Fact{Kind: kind, SubjectID: ref.RequestID, Version: rec.Sequence, StateHash: digest}}); e != nil {
			return e
		}
		return tx.Outbox().Enqueue(c, chain, id, []outbox.Destination{{ID: "local-events", Kind: outbox.CLI}}, s.d.Now().UTC())
	})
}
