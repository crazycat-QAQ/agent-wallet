package pairing

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/replacement"
	op "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/operations"
	"time"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/audit"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	p "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/policy"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	port "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

type SpendAuditSession interface {
	Append(context.Context, storage.TxPorts, audit.Request) error
	Close()
}

// One spendTx per transaction. Only an Owner grant needs the full ledger
// before reservation. Consume that read once, before the first write.
type spendTx struct {
	tx         storage.TxPorts
	grantQuota *quota.Snapshot
}

func (spend *spendTx) reservationQuota(c context.Context, scope quota.Scope) (quota.Snapshot, error) {
	snap := spend.grantQuota
	spend.grantQuota = nil
	if snap == nil {
		return verifiedQuota(c, spend.tx, scope)
	}
	if snap.Head.Scope != scope {
		return quota.Snapshot{}, core.ErrScopeMismatch
	}
	return *snap, nil
}

func (s *Service) HandleSigning(ctx context.Context, t port.TransportIdentity, request string, q p.PeerRequest, raw []byte) (p.Result, error) {
	lease, e := s.mpcLease(ctx)
	if e != nil {
		return p.Result{}, e
	}
	n := s.d.Sessions
	principal, h, e := n.authenticatePeer(ctx, lease, t, q)
	if e != nil {
		return p.Result{}, e
	}
	defer h.Destroy()
	v, e := n.decodeSpend(principal, request, raw)
	if e != nil {
		return p.Result{}, e
	}
	head := p.Head{Instance: n.d.Instance, Kind: p.SpendAuthorization, ID: request}
	estimated := v.body.Plan.Parameters().FeeContract == evm.AdditiveEstimateV1
	var initial SignAuthorization
	e = n.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		if estimated {
			old, err := tx.Peering().Get(tx.Context(), head.Instance, head.Kind, head.ID)
			if err == nil {
				var stored SignAuthorization
				if json.Unmarshal(old.Body.Payload, &stored) != nil || stored.Quote == nil {
					return core.ErrStorageFailure
				}
				v.quote = stored.Quote
			} else if !errors.Is(err, core.ErrNotFound) {
				return err
			}
		}
		var err error
		initial, _, err = n.checkSpend(tx.Context(), &spendTx{tx: tx}, principal, v)
		return err
	})
	if e != nil {
		return p.Result{}, e
	}
	if e = n.d.VerifySpend(ctx, initial.Entry.Ref.Wallet, v.wire.Config, v.intent, v.body); e != nil {
		return p.Result{}, e
	}
	if estimated && v.quote == nil {
		if n.d.QuoteSpend == nil {
			return p.Result{}, core.ErrAuthorizationUnavailable
		}
		quote, err := n.d.QuoteSpend(ctx, v.body.Plan)
		if err != nil {
			return p.Result{}, err
		}
		v.quote = &quote
		e = n.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
			var err error
			initial, _, err = n.checkSpend(tx.Context(), &spendTx{tx: tx}, principal, v)
			return err
		})
		if e != nil {
			return p.Result{}, e
		}
	}
	signer, e := n.d.BeginSpendAudit(ctx, lease)
	if e != nil {
		return p.Result{}, e
	}
	defer signer.Close()
	hash := sha256.Sum256(raw)
	payload, e := json.Marshal(initial)
	if e != nil {
		return p.Result{}, e
	}
	proposed, e := n.signRecordFor(ctx, h, head, principal.pair, "RESERVED", payload, hash, request)
	if e != nil {
		return p.Result{}, e
	}
	var receipt p.SignedRecord
	e = n.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		if e := n.peerWalletCurrent(c, tx, q.Body); e != nil {
			return e
		}
		spend := &spendTx{tx: tx}
		fresh, rules, e := n.checkSpend(c, spend, principal, v)
		if e != nil {
			return e
		}
		if !sameSpend(initial, fresh) || !n.d.Now().Before(initial.Entry.ValidUntil) {
			return core.ErrVersionConflict
		}
		legacy := v.wire
		legacy.ObservationStart = 0
		oldWire, err := json.Marshal(legacy)
		if err != nil {
			return err
		}
		legacy.Recipient = nil
		oldestWire, err := json.Marshal(legacy)
		if err != nil {
			return err
		}
		receipt, e = n.reserveSpend(c, spend, head, proposed, initial, rules, signer, sha256.Sum256(oldWire), sha256.Sum256(oldestWire))
		if e != nil {
			return e
		}
		return tx.Quota().SaveMPCPlan(c, initial.Entry.Ref, v.body.Plan, v.wire.ObservationStart)
	})
	if e != nil {
		return p.Result{}, e
	}
	op.BindSignSession(ctx, signSessionID(receipt.Proof.Message.Header.BodyHash), time.Time{})
	op.SignMark(ctx, op.ReceiptCommitted)
	original, e := encodeSignedPeerRecord(n.d.PeerCodec, n.d.Identity, receipt)
	if e != nil {
		return p.Result{}, errors.Join(core.ErrCommitUnknown, e)
	}
	result := p.Result{State: "RESERVED", Hash: hex.EncodeToString(receipt.Proof.Message.Header.BodyHash[:]), Version: 1, Payload: original}
	rawResult, e := json.Marshal(result)
	if e != nil {
		return p.Result{}, errors.Join(core.ErrCommitUnknown, e)
	}
	response, e := n.signRecordFor(ctx, h, p.Head{Instance: n.d.Instance, Kind: p.PairRuntime, ID: principal.pair.PairingID}, principal.pair, result.State, rawResult, principal.hash, string(q.Body.OperationID))
	if e != nil {
		return p.Result{}, errors.Join(core.ErrCommitUnknown, e)
	}
	result.Receipt, e = encodeSignedPeerRecord(n.d.PeerCodec, n.d.Identity, response)
	if e != nil {
		return p.Result{}, errors.Join(core.ErrCommitUnknown, e)
	}
	return result, nil
}
func sameSpend(a, b SignAuthorization) bool {
	// Timestamps describe the original reservation, not the retry.
	b.Entry.CreatedAt = a.Entry.CreatedAt
	b.Entry.UpdatedAt = a.Entry.UpdatedAt
	b.Entry.ValidUntil = a.Entry.ValidUntil
	return ((a.Quote == nil && b.Quote == nil) || (a.Quote != nil && b.Quote != nil && *a.Quote == *b.Quote)) && ((a.Variant == nil && b.Variant == nil) || (a.Variant != nil && b.Variant != nil && *a.Variant == *b.Variant)) && sameRecipient(a.Recipient, b.Recipient) && a.Config == b.Config && a.Binding == b.Binding && a.Agent.AgentID == b.Agent.AgentID && a.Agent.BindingVersion == b.Agent.BindingVersion && a.Agent.Key == b.Agent.Key && a.IntentProofHash == b.IntentProofHash && quota.SameReservation(a.Entry, b.Entry)
}
func (s *Sessions) reserveSpend(c context.Context, spend *spendTx, head p.Head, proposed p.SignedRecord, v SignAuthorization, rules policy.Rules, signer SpendAuditSession, oldHash, legacyHash [32]byte) (p.SignedRecord, error) {
	tx := spend.tx
	entry := v.Entry
	if entry.EVM.FeeContract == evm.AdditiveEstimateV1 && (v.Quote == nil || v.Quote.TotalFee != entry.EVM.MaximumGasCost) {
		return p.SignedRecord{}, core.ErrAuthorizationDenied
	}
	old, e := tx.Peering().Get(c, head.Instance, head.Kind, head.ID)
	if e == nil {
		var stored SignAuthorization
		if json.Unmarshal(old.Body.Payload, &stored) != nil {
			return p.SignedRecord{}, core.ErrStorageFailure
		}
		expected := proposed.Body.SourceHash
		if stored.Recipient == nil && v.Recipient != nil {
			expected = legacyHash
			v.Recipient = nil
		}
		if stored.Quote != nil && v.Quote != nil {
			// SourceHash still authenticates the exact confirmed plan and both proofs.
			v.Quote = stored.Quote
			v.Entry.EVM.MaximumGasCost = stored.Quote.TotalFee
		}
		if old.Body.SourceHash != expected && old.Body.SourceHash != oldHash || old.Body.PairingID != proposed.Body.PairingID || !sameSpend(stored, v) || !s.d.Now().Before(stored.Entry.ValidUntil) {
			return p.SignedRecord{}, core.ErrIdempotencyConflict
		}
		row, e := tx.Quota().Get(c, entry.Ref)
		if e != nil {
			return p.SignedRecord{}, e
		}
		if row.State != quota.Reserved && row.State != quota.Exposed {
			return p.SignedRecord{}, core.ErrInvalidTransition
		}
		return old, tx.Quota().Verify(c, entry.Ref)
	}
	if !errors.Is(e, core.ErrNotFound) {
		return p.SignedRecord{}, e
	}
	if v.Quote != nil {
		at := time.UnixMilli(int64(v.Quote.QuotedAtMS))
		now := s.d.Now()
		if at.After(now) || !now.Before(v.Quote.ExpiresAt()) {
			return p.SignedRecord{}, core.ErrAuthenticationExpired
		}
	}
	snap, e := spend.reservationQuota(c, quota.ScopeOf(entry.Ref))
	if e != nil {
		return p.SignedRecord{}, e
	}
	if e = s.checkSlot(c, tx, snap, v, rules); e != nil {
		return p.SignedRecord{}, e
	}
	if v.Variant != nil && v.Variant.Kind == replacement.Speedup {
		snap.LinkSpeedup(entry.Ref.RequestID, v.Variant.Parent)
	}
	if _, e = quota.Assess(rules, snap, entry, s.d.Now().UTC(), false); e != nil {
		return p.SignedRecord{}, e
	}
	if e = tx.Peering().Append(c, head, proposed); e != nil {
		return p.SignedRecord{}, e
	}
	chain := audit.Chain{Wallet: entry.Ref.Wallet, Environment: entry.Ref.Environment, Actor: core.RolePolicy}
	e = signer.Append(c, tx, audit.Request{Chain: chain, EventID: quota.EventID(entry.Ref, "auth"), Fact: audit.Fact{Kind: audit.Authorized, SubjectID: entry.ID, Version: snap.Head.Version + 1, StateHash: [32]byte(proposed.Proof.Message.Header.BodyHash)}})
	if e != nil {
		return p.SignedRecord{}, e
	}
	if e = tx.Outbox().Enqueue(c, chain, quota.EventID(entry.Ref, "auth"), s.d.OutboxDestinations, s.d.Now().UTC()); e != nil {
		return p.SignedRecord{}, e
	}
	if e := s.d.Networks.Check(entry.Plan.Binding.Selection, entry.EVM); e != nil {
		return p.SignedRecord{}, e
	}
	if e = tx.Quota().ReserveMPC(c, snap.Head, entry); e != nil {
		return p.SignedRecord{}, e
	}
	if !s.d.Now().Before(entry.ValidUntil) {
		return p.SignedRecord{}, core.ErrAuthenticationExpired
	}
	return proposed, nil
}
func verifiedQuota(c context.Context, tx storage.TxPorts, scope quota.Scope) (quota.Snapshot, error) {
	snap, e := tx.Quota().Snapshot(c, scope)
	if e != nil {
		return quota.Snapshot{}, e
	}
	for _, v := range snap.Entries {
		if e = tx.Quota().Verify(c, v.Ref); e != nil {
			return quota.Snapshot{}, e
		}
	}
	return snap, nil
}
