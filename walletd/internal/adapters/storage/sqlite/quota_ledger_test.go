//go:build linux || darwin

package sqlite

import (
	"context"
	"encoding/json"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	policy "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/policy"
	quota "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"testing"
	"time"
)

func quotaNumber(s string) evm.Uint256 {
	v, e := evm.ParseUint256(s)
	if e != nil {
		panic(e)
	}
	return v
}
func quotaCandidate(t *testing.T, h *engineFixture, kind evm.OperationKind, id string) quota.Entry {
	t.Helper()
	p := h.confirmed(t, kind, id)
	d, e := h.engine.Evaluate(context.Background(), p.Job.Ref)
	checkError(t, e, nil)
	if !d.PassedStaticRules() {
		t.Fatal(d.Reason)
	}
	now := time.Now().UTC()
	n, _ := p.Plan.Parameters().Nonce.Uint64()
	return quota.Entry{Ref: p.Job.Ref, ID: p.Job.Ref.RequestID, Plan: d.Plan, PolicyVersion: d.Policy.Head.Version, PolicyHash: d.Policy.Head.Hash, ProofHash: d.ConfirmationProofHash, EVM: d.EVM.Rules.Usage.Clone(), Slot: quota.Slot{Account: evm.NonceAccount{InstanceID: p.Job.Ref.Wallet.InstanceID, Environment: p.Job.Ref.Environment, Chain: p.Job.Binding.Selection.Chain, Address: p.Plan.Parameters().From}, Nonce: n, Generation: p.NonceGeneration}, State: quota.Reserved, Version: 1, CreatedAt: now, UpdatedAt: now, ValidUntil: now.Add(time.Minute)}
}
func quotaSnapshot(entries ...quota.Entry) quota.Snapshot {
	s := quota.Snapshot{Head: quota.Head{Scope: quota.ScopeOf(entries[0].Ref)}}
	for _, v := range entries {
		s.Head.Count++
		s.Head.Version += v.Version
		if v.UpdatedAt.After(s.Head.UpdatedAt) {
			s.Head.UpdatedAt = v.UpdatedAt
		}
		s.Entries = append(s.Entries, v)
	}
	return s
}
func quotaFork(e quota.Entry, id string, n uint64) quota.Entry {
	e = e.Clone()
	e.Ref.RequestID = id
	e.ID = id
	e.Slot.Nonce = n
	return e
}
func TestQuotaLedgerAmountsWindowsVersionsAndVariants(t *testing.T) {
	h := newEngineFixture(t)
	h.activate(t, h.fields)
	c := quotaCandidate(t, h, evm.NativeTransfer, "ledger-native")
	c.EVM.NativeValue = quotaNumber("60")
	c.EVM.MaximumGasCost = quotaNumber("2")
	rules := h.fields.Rules.Clone()
	rules.Window = policy.UTCDay
	rules.EVM[0].NativeValue.PerTransaction = quotaNumber("100")
	rules.EVM[0].NativeValue.PerWindow = quotaNumber("100")
	empty := quota.Snapshot{Head: quota.Head{Scope: quota.ScopeOf(c.Ref)}}
	now := c.CreatedAt.Add(time.Second)
	b, e := quota.Assess(rules, empty, c, now, false)
	checkError(t, e, nil)
	if b.Native != quotaNumber("40") {
		t.Fatal("native counted more than once")
	}
	a := quotaFork(c, "older", 7)
	a.PolicyHash[0] ^= 1
	c.PolicyVersion = 2
	_, e = quota.Assess(rules, quotaSnapshot(a), c, now, false)
	checkError(t, e, quota.Insufficient)
	a.CreatedAt = c.CreatedAt.Add(-48 * time.Hour)
	a.UpdatedAt = a.CreatedAt
	a.ValidUntil = a.CreatedAt.Add(time.Minute)
	_, e = quota.Assess(rules, quotaSnapshot(a), c, now, false)
	checkError(t, e, quota.Insufficient)
	a.State = quota.Exposed
	a.Version = 2
	a.UpdatedAt = c.CreatedAt
	_, e = quota.Assess(rules, quotaSnapshot(a), c, now, false)
	checkError(t, e, quota.Insufficient)
	b, e = quota.Assess(rules, quotaSnapshot(c), c, now, true)
	checkError(t, e, nil)
	if b.Native != quotaNumber("40") {
		t.Fatal("self reservation doubled")
	}
	rules.EVM[0].NativeValue.PerTransaction = quotaNumber("1000")
	rules.EVM[0].NativeValue.PerWindow = quotaNumber("1000")
	rules.EVM[0].MaxOutstanding = 1
	a = quotaFork(c, "variant", c.Slot.Nonce)
	a.Slot.Generation++
	b, e = quota.Assess(rules, quotaSnapshot(a), c, now, false)
	checkError(t, e, nil)
	if b.Outstanding != 0 || b.Native != quotaNumber("880") {
		t.Fatal("variant accounting")
	}
	a.Slot.Nonce++
	_, e = quota.Assess(rules, quotaSnapshot(a), c, now, false)
	checkError(t, e, quota.Insufficient)
	a = quotaFork(c, "finalized", 99)
	a.State = quota.Settled
	a.Version = 3
	a.Settlement = &quota.Settlement{EvidenceHash: [32]byte{1}, Success: false, ActualGas: quotaNumber("1"), FinalizedAt: now}
	a.UpdatedAt = now
	rules.EVM[0].MaxOutstanding = 10
	b, e = quota.Assess(rules, quotaSnapshot(a), c, now, false)
	checkError(t, e, nil)
	if b.Native != quotaNumber("940") || b.Gas != quota.Remaining(rules.EVM[0].GasBudget.PerWindow, quotaNumber("3")) {
		t.Fatal("revert spend or gas")
	}
	a.Settlement.Success = true
	rules.EVM[0].NativeValue.PerTransaction = quotaNumber("100")
	rules.EVM[0].NativeValue.PerWindow = quotaNumber("100")
	_, e = quota.Assess(rules, quotaSnapshot(a), c, now, false)
	checkError(t, e, quota.Insufficient)
}
func TestQuotaLedgerTokenUnknownSharedCountRateAndMetadata(t *testing.T) {
	h := newEngineFixture(t)
	h.activate(t, h.fields)
	c := quotaCandidate(t, h, evm.ERC20Transfer, "ledger-token")
	rules := h.fields.Rules.Clone()
	now := c.CreatedAt.Add(time.Second)
	a := quotaFork(c, "another", 99)
	rules.EVM[0].Tokens[0].Amount.PerTransaction = quotaNumber("4")
	rules.EVM[0].Tokens[0].Amount.PerWindow = quotaNumber("4")
	_, e := quota.Assess(rules, quotaSnapshot(a), c, now, false)
	checkError(t, e, quota.Insufficient)
	rules = h.fields.Rules.Clone()
	a.EVM.Token.Metadata.Version++
	_, e = quota.Assess(rules, quotaSnapshot(a), c, now, false)
	checkError(t, e, quota.Unavailable)
	a = quotaFork(c, "native", 99)
	a.EVM = evm.PolicyUsage{Operation: evm.NativeTransfer, Accounting: evm.TransferAccounting, NativeMetadata: c.EVM.NativeMetadata, NativeValue: quotaNumber("1"), MaximumGasCost: quotaNumber("1")}
	rules.TransactionCount = 1
	_, e = quota.Assess(rules, quotaSnapshot(a), c, now, false)
	checkError(t, e, quota.Insufficient)
	rules.TransactionCount = 100
	rules.Rate.MaxRequests = 1
	a.State = quota.Released
	a.Version = 2
	_, e = quota.Assess(rules, quotaSnapshot(a), c, now, false)
	checkError(t, e, quota.Insufficient)
	rules.Rate.MaxRequests = 100
	c.EVM.Operation = evm.TrustedContractCall
	c.EVM.Accounting = evm.OuterTransactionOnly
	c.EVM.Token = nil
	c.EVM.Trusted = &rules.EVM[0].TrustedCalls[0]
	b, e := quota.Assess(rules, quotaSnapshot(a), c, now, false)
	checkError(t, e, nil)
	if b.Token.Validate() == nil {
		t.Fatal("unknown token became zero")
	}
}
func seedQuotaEntry(t *testing.T, s *Store, e quota.Entry) {
	t.Helper()
	raw, x := json.Marshal(e)
	checkError(t, x, nil)
	_, x = s.db.Exec("INSERT INTO quota_heads(instance_id,wallet_id,environment,version,entry_count,updated_at) VALUES(?,?,?,?,?,?)", e.Ref.Wallet.InstanceID, e.Ref.Wallet.WalletID, e.Ref.Environment, int64(e.Version), 1, e.UpdatedAt.UTC().Format(businessTimeLayout))
	checkError(t, x, nil)
	_, x = s.db.Exec("INSERT INTO quota_entries(instance_id,request_id,wallet_id,reservation_id,state,version,encoded) VALUES(?,?,?,?,?,?,?)", e.Ref.Wallet.InstanceID, e.Ref.RequestID, e.Ref.Wallet.WalletID, e.ID, e.State, int64(e.Version), raw)
	checkError(t, x, nil)
}
func TestQuotaLedgerPersistenceCorruptionAndRestart(t *testing.T) {
	for _, mode := range []string{"restart", "head", "entry", "scope", "missing-head", "missing-table"} {
		t.Run(mode, func(t *testing.T) {
			h := newEngineFixture(t)
			h.activate(t, h.fields)
			c := quotaCandidate(t, h, evm.NativeTransfer, "stored")
			ctx := context.Background()
			checkError(t, h.f.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
				s, e := tx.Quota().Snapshot(tx.Context(), quota.ScopeOf(c.Ref))
				if e == nil && s.Head.Count != 0 {
					t.Fatal("not empty")
				}
				return e
			}), nil)
			seedQuotaEntry(t, h.f.s, c)
			switch mode {
			case "head":
				_, e := h.f.s.db.Exec("UPDATE quota_heads SET version=version+1")
				checkError(t, e, nil)
			case "entry":
				_, e := h.f.s.db.Exec("UPDATE quota_entries SET encoded=x'01'")
				checkError(t, e, nil)
			case "missing-head":
				_, e := h.f.s.db.Exec("ALTER TABLE quota_heads RENAME TO hidden_quota_heads")
				checkError(t, e, nil)
			case "missing-table":
				_, e := h.f.s.db.Exec("DROP TABLE quota_entries")
				checkError(t, e, nil)
			}
			checkError(t, h.f.s.Close(ctx), nil)
			h.f.s = openStore(t, h.f.opts)
			err := h.f.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
				scope := quota.ScopeOf(c.Ref)
				if mode == "scope" {
					scope.Environment = "other"
				}
				s, e := tx.Quota().Snapshot(tx.Context(), scope)
				if mode == "restart" && e == nil {
					if len(s.Entries) != 1 || s.Entries[0].Plan != c.Plan {
						t.Fatal("lost entry")
					}
				}
				return e
			})
			if mode == "restart" {
				checkError(t, err, nil)
			} else if err == nil {
				t.Fatal("corruption became empty balance")
			}
		})
	}
}
func TestQuotaLedgerOverflow(t *testing.T) {
	max := quotaNumber("115792089237316195423570985008687907853269984665640564039457584007913129639935")
	_, e := quota.Add(max, quotaNumber("1"))
	checkError(t, e, quota.Unavailable)
	if quota.Remaining(quotaNumber("1"), max) != quota.Zero() {
		t.Fatal("underflow")
	}
}

// Siblings may be cheaper than the newest version, and a speedup can itself
// be the parent of another speedup. Releasing one must leave the maximum
// still executable fee budget, independent of row order.
func TestMPCSpeedupBranchesShareOnlyVerifiedFunds(t *testing.T) {
	h := newEngineFixture(t)
	h.activate(t, h.fields)
	root := quotaCandidate(t, h, evm.ERC20Transfer, "base-transfer")
	root.Plan.Binding.BackendID = wallet.MPCBackendID
	root.State, root.Version = quota.Exposed, 2
	root.EVM.MaximumGasCost = quotaNumber("2")
	root.EVM.Token.Amount = quotaNumber("4")
	fork := func(id string, gas string) quota.Entry {
		v := quotaFork(root, id, root.Slot.Nonce)
		v.EVM.MaximumGasCost = quotaNumber(gas)
		return v
	}
	mid := fork("mid", "3")
	high := fork("high", "9")
	sibling := fork("sibling", "5")
	high.State, high.Version = quota.Reserved, 1
	sibling.State, sibling.Version = quota.Reserved, 1
	other := fork("other-nonce", "7")
	other.Slot.Nonce++
	rules := h.fields.Rules.Clone()
	rule := rules.EVM[0]
	now := root.CreatedAt.Add(time.Second)
	balance := func(s quota.Snapshot, wantGas string) {
		t.Helper()
		b, e := quota.Available(rules, s, rule.Selection, root.EVM.Token, now)
		checkError(t, e, nil)
		if b.Token != quota.Remaining(rule.Tokens[0].Amount.PerWindow, quotaNumber("8")) || b.Gas != quota.Remaining(rule.GasBudget.PerWindow, quotaNumber(wantGas)) {
			t.Fatalf("wrong shared usage with gas %s: %+v", wantGas, b)
		}
	}
	snapshot := func() quota.Snapshot {
		s := quotaSnapshot(high, other, sibling, root, mid)
		s.LinkSpeedup(high.Ref.RequestID, mid.Ref.RequestID)
		s.LinkSpeedup(mid.Ref.RequestID, root.Ref.RequestID)
		s.LinkSpeedup(sibling.Ref.RequestID, root.Ref.RequestID)
		return s
	}
	balance(snapshot(), "16")
	high.State, high.Version = quota.Released, 2
	balance(snapshot(), "12")
	sibling.State, sibling.Version = quota.Released, 2
	balance(snapshot(), "10")
	malformed := snapshot()
	malformed.LinkSpeedup(high.Ref.RequestID, other.Ref.RequestID)
	_, err := quota.Available(rules, malformed, rule.Selection, nil, now)
	checkError(t, err, quota.Unavailable)
	// The original wins while another variant is still reserved. Its gate can
	// no longer open, even before the release worker retires that reservation.
	high.State, high.Version = quota.Reserved, 1
	root.State, root.Version, root.UpdatedAt = quota.Settled, 3, now
	root.Settlement = &quota.Settlement{EvidenceHash: [32]byte{1}, Success: true, ActualGas: quotaNumber("1"), FinalizedAt: now}
	mid.State, mid.Version, mid.UpdatedAt = quota.Settled, 3, now
	mid.Settlement = &quota.Settlement{EvidenceHash: [32]byte{2}, Superseded: true, ActualGas: quota.Zero(), FinalizedAt: now}
	balance(snapshot(), "8")

}
