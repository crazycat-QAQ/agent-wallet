package pairing

import (
	"context"
	"encoding/json"
	"errors"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	"sort"
	"time"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/audit"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	base "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	p "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	r "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/recovery"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/replacement"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

type CancellationFees struct {
	Chain  string
	Sender evm.Address
	Nonce  uint64
	Fees   evm.EIP1559FeeBounds
}
type CancellationQuote struct {
	approved         map[string]evm.FeeQuote
	Groups           []CancellationFees `json:",omitempty"`
	RecipientPublic  [32]byte
	RecipientVersion uint32
	ID, Recovery     core.OperationID
	TotalGas         evm.Uint256
	Fees             evm.EIP1559FeeBounds `json:",omitzero"`
	Expiry           identity.MessageTime
}

func quoteForBatch(b r.CancellationBatch) CancellationQuote {
	q := CancellationQuote{approved: make(map[string]evm.FeeQuote), ID: b.ID, Recovery: b.Recovery, Expiry: b.Expiry, TotalGas: b.TotalGas, RecipientPublic: b.RecipientPublic, RecipientVersion: b.RecipientVersion}
	for _, p := range b.Plans {
		q.approved[p.Parent] = p.Quote
		q.Groups = append(q.Groups, CancellationFees{p.Binding.Selection.Chain.Reference, p.Sender, p.Nonce, p.Fees})
	}
	return q
}

const maxCancellationAttempts = 16

type cancellationItem struct {
	plan   r.Cancellation
	source quota.Entry
	start  uint64
}

func (n *TaskParticipant) recoveryGeneration(c context.Context, tx storage.TxPorts, ref core.WalletRef) (storage.Replacement, storage.RefreshOperation, identity.MessageDigest, error) {
	if n.s.d.Role == core.RolePolicy {
		if e := tx.AuthorityStateRecoveryGuard().CheckSigning(c, core.RolePolicy); e != nil {
			return storage.Replacement{}, storage.RefreshOperation{}, identity.MessageDigest{}, e
		}
	}
	x, e := tx.DeviceRecovery().Replacement(c, ref)
	if e != nil {
		return x, storage.RefreshOperation{}, identity.MessageDigest{}, e
	}
	op, e := tx.Refresh().Get(c, x.Session)
	if e != nil {
		return x, op, identity.MessageDigest{}, e
	}
	w, e := tx.Wallets().Get(c, ref)
	if e != nil {
		return x, op, identity.MessageDigest{}, e
	}
	rec, mat, e := tx.MPCConfigs().ActiveSource(c, ref)
	if e != nil {
		return x, op, identity.MessageDigest{}, e
	}
	if !x.Confirmed || w.State != core.WalletRecoveryLocked || rec.Descriptor != op.Descriptor || op.Statements[0].Config != mat.Config || op.Statements[1].Config != mat.Config {
		return x, op, identity.MessageDigest{}, core.ErrInvalidTransition
	}
	return x, op, mat.Config, n.replacementBinding(c, tx, op.Grant.Body.PairingID, rec.Descriptor, x.Intent)
}

// Same-Nonce recovery attempts compete for a single fee. After finality replace
// that group's hold with the actual charge, keeping other groups outstanding.
func recoveryGasUsage(c context.Context, tx storage.TxPorts, snap quota.Snapshot, id core.OperationID, winner *quota.Slot, actual evm.Uint256) (evm.Uint256, evm.Uint256, error) {
	used, held := actual, quota.Zero()
	maxima := map[quota.Slot]evm.Uint256{}
	for _, row := range snap.Entries {
		if row.Source != quota.SourceRecoveryCancel {
			continue
		}
		cancellation, err := tx.DeviceRecovery().Cancellation(c, row.Ref.Wallet, row.ID)
		if err != nil {
			return used, held, err
		}
		if cancellation.Batch.Recovery != id {
			continue
		}
		if row.State == quota.Settled {
			used, err = quota.Add(used, row.Settlement.ActualGas)
			if err != nil {
				return used, held, err
			}
		}
		if row.State == quota.Reserved || row.State == quota.Exposed {
			slot := row.Slot
			slot.Generation = 1
			m, ok := maxima[slot]
			if !ok || quota.Compare(row.EVM.MaximumGasCost, m) > 0 {
				maxima[slot] = row.EVM.MaximumGasCost
			}
		}
	}
	for slot, amount := range maxima {
		if winner != nil && slot.SameNonce(*winner) {
			held = amount
			continue
		}
		var err error
		used, err = quota.Add(used, amount)
		if err != nil {
			return used, held, err
		}
	}
	return used, held, nil
}
func (n *TaskParticipant) cancellationQuote(c context.Context, tx storage.TxPorts, ref core.WalletRef, q CancellationQuote) (r.CancellationBatch, []cancellationItem, error) {
	var batch r.CancellationBatch
	x, _, cfg, e := n.recoveryGeneration(c, tx, ref)
	if e != nil {
		return batch, nil, e
	}
	f := x.Intent.Freeze
	if q.Recovery != f.ID || q.Expiry <= identity.MessageTime(n.s.d.Now().UnixMilli()) {
		return batch, nil, core.ErrScopeMismatch
	}
	batch = r.CancellationBatch{RecipientPublic: q.RecipientPublic, RecipientVersion: q.RecipientVersion, ID: q.ID, Recovery: f.ID, Environment: f.Environment, Local: f.NewLocal.Instance, Policy: f.Policy, Wallet: f.Wallet, KeyRef: f.KeyRef, Config: cfg, Expiry: q.Expiry, TotalGas: q.TotalGas}
	snap, e := verifiedQuota(c, tx, quota.Scope{Environment: f.Environment, Wallet: ref})
	if e != nil {
		return batch, nil, e
	}
	type nonceKey struct {
		chain  string
		sender evm.Address
		nonce  uint64
	}
	selected := map[nonceKey]evm.EIP1559FeeBounds{}
	for _, g := range q.Groups {
		k := nonceKey{g.Chain, g.Sender, g.Nonce}
		if _, ok := selected[k]; ok || g.Fees.Validate() != nil {
			return batch, nil, core.ErrInvalidArgument
		}
		selected[k] = g.Fees
	}
	groups := map[quota.Slot]cancellationItem{}
	pending := map[quota.Slot]evm.Uint256{}
	settled := quota.Zero()
	counts := map[quota.Slot]int{}
	for _, v := range snap.Entries {
		slot := v.Slot
		slot.Generation = 1
		if v.Source == quota.SourceRecoveryCancel {
			old, err := tx.DeviceRecovery().Cancellation(c, v.Ref.Wallet, v.ID)
			if err != nil {
				return batch, nil, err
			}
			if old.Batch.Recovery != q.Recovery {
				continue
			}
			counts[slot]++
			if v.State == quota.Settled {
				settled, e = quota.Add(settled, v.Settlement.ActualGas)
				if e != nil {
					return batch, nil, e
				}
			}
			if v.State == quota.Reserved || v.State == quota.Exposed {
				if m, ok := pending[slot]; !ok || quota.Compare(m, v.EVM.MaximumGasCost) < 0 {
					pending[slot] = v.EVM.MaximumGasCost
				}
			}
		}
		if v.State != quota.Exposed && v.State != quota.Reserved {
			continue
		}
		fees := q.Fees
		if len(selected) > 0 {
			var ok bool
			fees, ok = selected[nonceKey{v.Slot.Account.Chain.Reference, v.Slot.Account.Address, v.Slot.Nonce}]
			if !ok {
				continue
			}
		}
		if v.State == quota.Reserved && v.Source != quota.SourceRecoveryCancel {
			return batch, nil, core.ErrInvalidTransition
		}
		old, e := tx.Quota().MPCPlan(c, v.Ref)
		if e != nil {
			return batch, nil, e
		}
		params := old.Plan.Parameters()
		if !replacement.FeeBumped(params.MaxFeePerGas, fees.MaxFeePerGas) || !replacement.FeeBumped(params.MaxPriorityFeePerGas, fees.MaxPriorityFeePerGas) {
			return batch, nil, core.ErrInvalidArgument
		}
		if v.Source == quota.SourceRecoveryCancel {
			continue
		}
		binding := old.Plan.Header().Binding
		binding.Wallet.InstanceID = f.NewLocal.Instance
		item := cancellationItem{r.Cancellation{Parent: v.Ref.RequestID, Binding: binding, Sender: params.From, Nonce: v.Slot.Nonce, Fees: fees, Contract: params.FeeContract, Units: evm.AssetUnits{Native: params.Units.Native}}, v, old.ObservationStart}
		if group, ok := groups[slot]; ok {
			if group.plan.Binding != binding {
				return batch, nil, core.ErrScopeMismatch
			}
			if group.plan.Parent < item.plan.Parent {
				item = group
			}
			item.start = min(group.start, old.ObservationStart)
		}
		groups[slot] = item
	}
	if len(selected) > 0 && len(groups) != len(selected) {
		return batch, nil, core.ErrScopeMismatch
	}
	var items []cancellationItem
	for slot, item := range groups {
		if counts[slot] >= maxCancellationAttempts {
			return batch, nil, quota.Insufficient
		}
		if item.plan.Contract == evm.AdditiveEstimateV1 {
			draft, err := item.plan.Plan()
			if err != nil {
				return batch, nil, err
			}
			if n.s.d.QuoteSpend == nil {
				return batch, nil, core.ErrAuthorizationUnavailable
			}
			live, err := n.s.d.QuoteSpend(c, draft)
			if err != nil {
				return batch, nil, err
			}
			if live.ValidateFor(draft.Parameters(), item.plan.Binding.Selection.Chain.Reference, draft.Value()) != nil {
				return batch, nil, core.ErrScopeMismatch
			}
			item.plan.Quote = live
			if q.approved != nil {
				old, ok := q.approved[item.plan.Parent]
				if !ok || old.ValidateFor(draft.Parameters(), item.plan.Binding.Selection.Chain.Reference, draft.Value()) != nil || !n.s.d.Now().Before(old.ExpiresAt()) || quota.Compare(live.L1DataFee, old.L1DataFee) > 0 || quota.Compare(live.OperatorFee, old.OperatorFee) > 0 {
					return batch, nil, quota.Insufficient
				}
				item.plan.Quote = old
			}
		}
		cost, e := item.plan.Cost()
		if e != nil {
			return batch, nil, e
		}
		if m, ok := pending[slot]; !ok || quota.Compare(m, cost) < 0 {
			pending[slot] = cost
		}
		items = append(items, item)
	}
	for _, cost := range pending {
		settled, e = quota.Add(settled, cost)
		if e != nil {
			return batch, nil, e
		}
	}
	if quota.Compare(settled, q.TotalGas) > 0 {
		return batch, nil, quota.Insufficient
	}
	sort.Slice(items, func(i, j int) bool { return r.BeforeCancellation(items[i].plan, items[j].plan) })
	for _, item := range items {
		batch.Plans = append(batch.Plans, item.plan)
	}
	_, e = batch.Digest()
	return batch, items, e
}
func (n *TaskParticipant) PrepareCancellations(ctx context.Context, b p.OwnerRequest) (p.Result, error) {
	s := n.s
	cmd := b.Body
	if s.d.Role != core.RolePolicy || cmd.Action != p.PrepareCancellations || cmd.Validate() != nil || cmd.Instance != s.d.Instance || b.Proof.Message.Request.RequestID != string(cmd.OperationID) {
		return p.Result{}, core.ErrScopeMismatch
	}
	var q CancellationQuote
	if json.Unmarshal(cmd.Payload, &q) != nil {
		return p.Result{}, core.ErrInvalidMessageEncoding
	}
	hash, e := s.d.PeerCodec.HashPeerCommand(cmd)
	if e != nil {
		return p.Result{}, e
	}
	ref := core.WalletRef{InstanceID: cmd.Instance, WalletID: cmd.WalletID}
	owner, e := s.ownerFor(ctx, b.Proof, identity.APIAction(cmd.Action), hash, identity.MessageResource{Kind: identity.ResourceWallet, InstanceID: ref.InstanceID, WalletID: ref.WalletID})
	if e != nil {
		return p.Result{}, e
	}
	// Drain only the old ordinary reservations. B checks the freeze fence,
	// absence of a final Gate, and terminal session before releasing each one.
	var reserved []job.JobRef
	e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		if _, e := s.d.Authenticate.CurrentOwner(c, tx, owner); e != nil {
			return e
		}
		x, op, _, e := n.recoveryGeneration(c, tx, ref)
		if e != nil {
			return e
		}
		if cmd.Version != x.Intent.Binding.Version || cmd.PairingID != op.Grant.Body.PairingID || q.Recovery != x.Intent.Freeze.ID {
			return core.ErrScopeMismatch
		}
		snap, e := verifiedQuota(c, tx, quota.Scope{Environment: s.d.Environment, Wallet: ref})
		if e != nil {
			return e
		}
		for _, v := range snap.Entries {
			if v.State == quota.Reserved && v.Source != quota.SourceRecoveryCancel {
				reserved = append(reserved, v.Ref)
			}
		}
		return nil
	})
	if e != nil {
		return p.Result{}, e
	}
	for _, ref := range reserved {
		if e = n.ReconcilePolicyQuota(ctx, ref, nil); e != nil {
			return p.Result{}, e
		}
	}
	var denied error
	var out p.Result
	e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		if _, e := s.d.Authenticate.CurrentOwner(c, tx, owner); e != nil {
			return e
		}
		batch, _, e := n.cancellationQuote(c, tx, ref, q)
		if errors.Is(e, quota.Insufficient) {
			denied = e
			return tx.Recovery().SaveCheck(c, ref, storage.MaintenanceCheck{Kind: "recovery", Subject: string(q.Recovery), State: waitingBudget, CheckedAt: s.d.Now().UTC()})
		}
		if e != nil {
			return e
		}
		if e = tx.Recovery().SaveCheck(c, ref, storage.MaintenanceCheck{Kind: "recovery", Subject: string(q.Recovery), State: "WAITING_OWNER_CONFIRMATION", CheckedAt: s.d.Now().UTC()}); e != nil {
			return e
		}
		raw, e := json.Marshal(batch)
		out = p.Result{State: "CANCELLATIONS_PREPARED", Hash: string(q.ID), Payload: raw}
		return e
	})
	if e != nil {
		return out, e
	}
	return out, denied
}
func (n *TaskParticipant) verifyCancellation(c context.Context, tx storage.TxPorts, b r.CancellationBatch, proof identity.SignedRecoveryCommand) error {
	h, e := b.Digest()
	if e != nil {
		return e
	}
	m := proof.Message
	if m.Header.BodyHash != h || m.Header.BodyType != "recovery.cancel.confirm.v1" || m.Header.Resource != (identity.MessageResource{Kind: identity.ResourceWallet, InstanceID: b.Policy, WalletID: b.Wallet}) || m.Header.Environment != b.Environment || m.Expiry != b.Expiry || m.Request.RequestID != string(b.ID) || m.Request.IdempotencyKey != string(b.ID) || n.s.d.Environment != b.Environment {
		return core.ErrScopeMismatch
	}
	owner, e := tx.Identity().GetActiveOwner(c, n.s.d.Instance)
	if e != nil {
		return e
	}
	if owner.Key.KeyID != m.Header.KeyID || core.StateVersion(owner.Ref.CredentialVersion) != m.Header.CredentialVersion {
		return core.ErrAuthenticationFailed
	}
	return n.s.d.Signatures.VerifyRecoveryCommand(c, owner.Key.PublicKey, proof)
}

// B commits every reservation and the Owner sequence together. Its signed
// receipts can be carried to A by an untrusted client after a lost response.
func (n *TaskParticipant) ConfirmCancellations(ctx context.Context, b r.CancellationBatch, proof identity.SignedRecoveryCommand, receipts [][]byte) (p.Result, error) {
	ctx = storage.PeerAdmission(ctx)
	s := n.s
	hash, e := b.Digest()
	if e != nil {
		return p.Result{}, e
	}
	ref := core.WalletRef{InstanceID: s.d.Instance, WalletID: b.Wallet}
	h, e := n.device(ctx)
	if e != nil {
		return p.Result{}, e
	}
	defer h.Destroy()
	var pair base.Authorization
	var version core.StateVersion
	var committed bool
	e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		if e := n.verifyCancellation(c, tx, b, proof); e != nil {
			return e
		}
		if s.d.Role == core.RolePolicy && len(receipts) == 0 {
			old, err := tx.DeviceRecovery().Cancellation(c, ref, r.CancellationID(hash, 0))
			if err == nil {
				if old.Proof != proof {
					return core.ErrIdempotencyConflict
				}
				committed = true
				return nil
			}
			if !errors.Is(err, core.ErrNotFound) {
				return err
			}
		}
		x, op, cfg, e := n.recoveryGeneration(c, tx, ref)
		if e != nil {
			return e
		}
		if b.Config != cfg || b.Recovery != x.Intent.Freeze.ID || b.Local != x.Intent.Binding.Devices.Local.Instance || b.Policy != x.Intent.Freeze.Policy || b.KeyRef != x.Intent.Freeze.KeyRef {
			return core.ErrScopeMismatch
		}
		pair, e = s.approval(c, tx, op.Grant.Body.PairingID, h.Identity())
		version = x.Intent.Binding.Version
		return e
	})
	if e != nil {
		return p.Result{}, e
	}
	if committed {
		return n.reservedCancellations(ctx, b, hash)
	}
	local := s.d.Role == core.RoleLocal
	if local && len(receipts) != len(b.Plans) || !local && len(receipts) != 0 {
		return p.Result{}, core.ErrInvalidArgument
	}
	if local {
		l, e := n.lease(ctx)
		if e != nil {
			return p.Result{}, e
		}
		pub, e := s.d.ResultRecipient(ctx, l, base.RecipientRef{Version: b.RecipientVersion, KeyID: base.OwnerRecipientID(b.RecipientPublic)})
		if e != nil || pub != b.RecipientPublic || b.RecipientVersion != s.d.RecipientVersion {
			return p.Result{}, core.ErrScopeMismatch
		}
		return n.importCancellation(ctx, b, proof, receipts, pair, h, ref)
	}
	owner, e := s.d.Authenticate.VerifyRecoveryCommand(ctx, proof)
	if e != nil {
		return p.Result{}, e
	}
	if e = s.d.Authorize.Authorize(ctx, owner, "recovery.cancel.confirm", proof.Message.Header.Resource); e != nil {
		return p.Result{}, e
	}
	lease, e := n.lease(ctx)
	if e != nil {
		return p.Result{}, e
	}
	auditor, e := s.d.BeginSpendAudit(ctx, lease)
	if e != nil {
		return p.Result{}, e
	}
	defer auditor.Close()
	// Prepare device signatures outside the SQLite writer. The writer re-derives the complete batch before accepting any of them.
	var items []cancellationItem
	var existing bool
	e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		_, err := tx.DeviceRecovery().Cancellation(tx.Context(), ref, r.CancellationID(hash, 0))
		if err == nil {
			existing = true
			return nil
		}
		if !errors.Is(err, core.ErrNotFound) {
			return err
		}
		_, items, err = n.cancellationQuote(tx.Context(), tx, ref, quoteForBatch(b))
		return err
	})
	if e != nil {
		return p.Result{}, e
	}
	records := make([]p.SignedRecord, len(items))
	entries := make([]quota.Entry, len(items))
	prepare := func(c context.Context) error {

		for i, item := range items {

			plan, e := item.plan.Plan()
			if e != nil {
				return e
			}
			ph, e := s.d.Plans.HashPlan(plan)
			if e != nil {
				return e
			}
			id := r.CancellationID(hash, i)
			entry := item.source
			entry.Ref.RequestID = id
			entry.ID = id
			entry.State = quota.Reserved
			entry.Version = 1
			entry.Settlement = nil
			entry.Source = quota.SourceRecoveryCancel
			grantHash := [32]byte(hash)
			entry.GrantHash = &grantHash
			entry.ProofHash = owner.ProofHash()
			entry.PolicyHash = [32]byte{}
			entry.PolicyVersion = 0
			entry.Plan.Hash = ph
			entry.Plan.Binding = plan.Header().Binding
			entry.Plan.Binding.Wallet = ref
			entry.CreatedAt = s.d.Now().UTC()
			entry.UpdatedAt = entry.CreatedAt
			entry.ValidUntil = time.UnixMilli(int64(b.Expiry)).UTC()
			gas, e := item.plan.Cost()
			if e != nil {
				return e
			}
			entry.EVM = evm.PolicyUsage{FeeContract: item.plan.Contract, Operation: evm.NativeTransfer, Accounting: evm.TransferAccounting, NativeMetadata: entry.EVM.NativeMetadata, NativeValue: quota.Zero(), MaximumGasCost: gas}
			grant := SignAuthorization{Recipient: &resultRecipient{Version: b.RecipientVersion, Public: b.RecipientPublic}, Config: b.Config, Binding: version, Entry: entry, IntentProofHash: owner.ProofHash(), Variant: &variantOrigin{Parent: item.plan.Parent, Kind: replacement.Cancel, GrantHash: hash}}
			raw, e := json.Marshal(grant)
			if e != nil {
				return e
			}
			head := p.Head{Instance: s.d.Instance, Kind: p.SpendAuthorization, ID: id}
			signed, e := s.signRecordFor(c, h, head, pair, "RESERVED", raw, hash, id)
			if e != nil {
				return e
			}
			records[i] = signed
			entries[i] = entry
		}
		return nil
	}
	if e = prepare(ctx); e != nil {
		return p.Result{}, e
	}
	_, e = s.d.Replay.Execute(ctx, owner, identity.ReplayExecution{OperationID: b.ID, BodyType: proof.Message.Header.BodyType, BodyHash: hash}, func(c context.Context, tx storage.TxPorts, _ core.OperationRef) ([]byte, error) {
		if e := s.current(c, tx, owner, h.Identity()); e != nil {
			return nil, e
		}
		fresh, items, e := n.cancellationQuote(c, tx, ref, quoteForBatch(b))
		if e != nil {
			return nil, e
		}
		want, e := fresh.Digest()
		if e != nil || want != hash {
			return nil, core.ErrVersionConflict
		}
		if existing || len(items) != len(records) {
			return nil, core.ErrIdempotencyConflict
		}

		for i, item := range items {
			id := r.CancellationID(hash, i)
			head := p.Head{Instance: s.d.Instance, Kind: p.SpendAuthorization, ID: id}
			signed := records[i]
			entry := entries[i]
			plan, e := item.plan.Plan()
			if e != nil {
				return nil, e
			}
			if e = tx.DeviceRecovery().PutCancellation(c, ref, storage.ConfirmedCancellation{Batch: b, Index: i, Proof: proof, PlanHash: entry.Plan.Hash}); e != nil {
				return nil, e
			}
			if e = tx.Peering().Append(c, head, signed); e != nil {
				return nil, e
			}
			snap, e := tx.Quota().Snapshot(c, quota.ScopeOf(entry.Ref))
			if e != nil {
				return nil, e
			}
			chain := audit.Chain{Environment: b.Environment, Wallet: ref, Actor: core.RolePolicy}
			if e = auditor.Append(c, tx, audit.Request{Chain: chain, EventID: quota.EventID(entry.Ref, "auth"), Fact: audit.Fact{Kind: audit.Authorized, SubjectID: id, Version: snap.Head.Version + 1, StateHash: signed.Proof.Message.Header.BodyHash}}); e != nil {
				return nil, e
			}
			if e = tx.Outbox().Enqueue(c, chain, quota.EventID(entry.Ref, "auth"), s.d.OutboxDestinations, s.d.Now().UTC()); e != nil {
				return nil, e
			}
			if e := n.s.d.Networks.Check(entry.Plan.Binding.Selection, entry.EVM); e != nil {
				return nil, e
			}
			if e = tx.Quota().ReserveMPC(c, snap.Head, entry); e != nil {
				return nil, e
			}
			if e = tx.Quota().SaveMPCPlan(c, entry.Ref, plan, item.start); e != nil {
				return nil, e
			}
		}
		return hash[:], nil
	})
	if e != nil {
		return p.Result{}, e
	}
	return n.reservedCancellations(ctx, b, hash)
}
func (n *TaskParticipant) reservedCancellations(ctx context.Context, b r.CancellationBatch, hash identity.MessageDigest) (p.Result, error) {
	s := n.s
	list := make([][]byte, len(b.Plans))
	e := s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		for i := range list {
			row, e := tx.Peering().Get(tx.Context(), s.d.Instance, p.SpendAuthorization, r.CancellationID(hash, i))
			if e != nil {
				return e
			}
			list[i], e = encodeSignedPeerRecord(s.d.PeerCodec, s.d.Identity, row)
			if e != nil {
				return e
			}
		}
		return nil
	})
	if e != nil {
		return p.Result{}, e
	}
	raw, e := json.Marshal(list)
	return p.Result{State: "CANCELLATIONS_RESERVED", Hash: string(b.ID), Payload: raw}, e
}
func (n *TaskParticipant) importCancellation(ctx context.Context, b r.CancellationBatch, proof identity.SignedRecoveryCommand, receipts [][]byte, pair base.Authorization, h identity.DeviceKeyHandle, ref core.WalletRef) (p.Result, error) {
	hash, _ := b.Digest()
	s := n.s
	mirrors := make([]p.SignedRecord, len(receipts))
	for i, raw := range receipts {
		id := r.CancellationID(hash, i)
		signed, e := s.verifyRemoteRecord(ctx, pair, raw, p.SpendAuthorization, id)
		if e != nil {
			return p.Result{}, e
		}
		mirrors[i], e = s.signRecordFor(ctx, h, p.Head{Instance: s.d.Instance, Kind: p.SpendAuthorization, ID: id}, pair, "MIRRORED", raw, signed.Proof.Message.Header.BodyHash, id)
		if e != nil {
			return p.Result{}, e
		}
	}
	err := s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		_, _, cfg, e := n.recoveryGeneration(c, tx, ref)
		if e != nil || cfg != b.Config {
			return core.ErrInvalidTransition
		}
		if e = n.verifyCancellation(c, tx, b, proof); e != nil {
			return e
		}
		now := identity.MessageTime(s.d.Now().UnixMilli())
		if now < proof.Message.IssuedAt {
			return core.ErrAuthenticationExpired
		}
		for i, raw := range receipts {
			id := r.CancellationID(hash, i)
			signed, e := s.verifyRemoteRecord(c, pair, raw, p.SpendAuthorization, id)
			if e != nil {
				return e
			}
			if signed.Body.SourceHash != hash || signed.Body.State != "RESERVED" {
				return core.ErrScopeMismatch
			}
			var g SignAuthorization
			if json.Unmarshal(signed.Body.Payload, &g) != nil {
				return core.ErrInvalidMessageEncoding
			}
			v := storage.ConfirmedCancellation{Batch: b, Index: i, Proof: proof}
			v.PlanHash = g.Entry.Plan.Hash
			if _, e = n.checkedCancelPlan(v, g); e != nil {
				return e
			}
			old, e := tx.DeviceRecovery().Cancellation(c, ref, id)
			if e == nil {
				mirror, e := tx.Peering().Get(c, ref.InstanceID, p.SpendAuthorization, id)
				if e != nil || old.Proof != proof || mirror.Body.SourceHash != signed.Proof.Message.Header.BodyHash {
					return core.ErrIdempotencyConflict
				}
				continue
			}
			if !errors.Is(e, core.ErrNotFound) {
				return e
			}
			if now >= b.Expiry {
				return core.ErrAuthenticationExpired
			}
			head := p.Head{Instance: s.d.Instance, Kind: p.SpendAuthorization, ID: id}
			mirror := mirrors[i]
			if e = tx.Peering().Append(c, head, mirror); e != nil {
				return e
			}
			if e = tx.DeviceRecovery().PutCancellation(c, ref, v); e != nil {
				return e
			}
		}
		return nil
	})
	if err != nil {
		return p.Result{}, err
	}
	requests := make([]string, len(receipts))
	for i := range requests {
		requests[i] = r.CancellationID(hash, i)
	}
	raw, err := json.Marshal(requests)
	return p.Result{State: "CANCELLATIONS_CONFIRMED", Hash: string(b.ID), Payload: raw}, err
}
func (n *TaskParticipant) checkedCancelPlan(v storage.ConfirmedCancellation, g SignAuthorization) (evm.TransactionPlan, error) {
	hash, e := v.Batch.Digest()
	if e != nil || v.Index < 0 || v.Index >= len(v.Batch.Plans) {
		return evm.TransactionPlan{}, core.ErrInvalidArgument
	}
	p := v.Batch.Plans[v.Index]
	plan, e := p.Plan()
	if e != nil {
		return plan, e
	}
	ph, e := n.s.d.Plans.HashPlan(plan)
	raw, err := n.s.d.Identity.EncodeSignedRecoveryCommand(v.Proof)
	gas, errCost := p.Cost()
	if e != nil || err != nil || errCost != nil || g.Entry.EVM.FeeContract != p.Contract {
		return evm.TransactionPlan{}, core.ErrInvalidMessageEncoding
	}
	entry := g.Entry
	expected := p.Binding
	expected.Wallet.InstanceID = v.Batch.Policy
	if entry.Validate() != nil || entry.Source != quota.SourceRecoveryCancel || entry.State != quota.Reserved || entry.ID != r.CancellationID(hash, v.Index) || entry.Ref.RequestID != entry.ID || entry.Ref.Environment != v.Batch.Environment || entry.Plan.Binding != expected || entry.Plan.Hash != ph || v.PlanHash != ph {
		return evm.TransactionPlan{}, core.ErrScopeMismatch
	}
	if g.Recipient == nil || g.Recipient.Version != v.Batch.RecipientVersion || g.Recipient.Public != v.Batch.RecipientPublic || g.Config != v.Batch.Config || g.Variant == nil || g.Variant.Kind != replacement.Cancel || g.Variant.Parent != p.Parent || g.Variant.GrantHash != hash {
		return evm.TransactionPlan{}, core.ErrScopeMismatch
	}
	proofHash := identity.ProofDigest(identity.DomainRecoveryCommand, raw)
	if entry.GrantHash == nil || *entry.GrantHash != hash || entry.ProofHash != proofHash || g.IntentProofHash != proofHash || entry.ValidUntil.UnixMilli() != int64(v.Batch.Expiry) || entry.EVM.MaximumGasCost != gas || entry.Slot.Account.Address != p.Sender || entry.Slot.Nonce != p.Nonce {
		return evm.TransactionPlan{}, core.ErrScopeMismatch
	}

	return plan, nil
}
