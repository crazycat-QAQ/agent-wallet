//go:build linux || darwin

package sqlite

import (
	"context"
	chainadapter "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/chain/evm"
	quotaapp "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/quota"
	chain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	quota "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"reflect"
	"testing"
	"time"
)

// Real chain evidence verifier fed public test observations, including its
// canonical rechecks/finality rules. No caller-uploaded finalized boolean.
type quotaFinalityRPC struct {
	plan  evm.TransactionPlan
	mode  string
	calls int
}

func (r *quotaFinalityRPC) Selection() chain.Selection { return r.plan.Header().Binding.Selection }
func (r *quotaFinalityRPC) ChainID(context.Context) (evm.Uint256, error) {
	return evm.ParseUint256(r.Selection().Chain.Reference)
}
func (r *quotaFinalityRPC) head(n uint64) evm.BlockHeader {
	return evm.BlockHeader{Reference: evm.BlockReference{Number: n, Hash: [32]byte{byte(n)}}, ParentHash: [32]byte{byte(n - 1)}, BaseFeePerGas: r.plan.Parameters().MaxFeePerGas}
}
func (r *quotaFinalityRPC) Header(_ context.Context, q evm.BlockRequest) (evm.BlockHeader, error) {
	r.calls++
	n := uint64(44)
	if r.mode == "confirming" {
		n = 42
	}
	if q.Tag == evm.BlockByNumber {
		n = q.Number
	}
	h := r.head(n)
	if r.mode == "reorg" && q.Tag == evm.BlockByNumber && n == 42 {
		h.Reference.Hash[1] = 9
	}
	if r.mode == "unavailable" {
		return h, evm.ErrRPCUnavailable
	}
	return h, nil
}
func (r *quotaFinalityRPC) Account(_ context.Context, _ evm.Address, n uint64) (evm.AccountState, error) {
	nonce, _ := r.plan.Parameters().Nonce.Uint64()
	if r.mode != "unobserved" {
		nonce++
	}
	return evm.AccountState{At: r.head(n).Reference, ConfirmedNonce: nonce, PendingNonce: nonce, Balance: quotaNumber("100000000000")}, nil
}
func (r *quotaFinalityRPC) Block(_ context.Context, n uint64) (evm.ObservedBlock, error) {
	nonce, _ := r.plan.Parameters().Nonce.Uint64()
	return evm.ObservedBlock{Header: r.head(n), Transactions: []evm.TransactionLocator{{Hash: evm.NewTransactionHash([32]byte{9}), Sender: r.plan.Parameters().From, Nonce: nonce, Type: 2}}}, nil
}
func (r *quotaFinalityRPC) Transaction(context.Context, evm.TransactionHash) (evm.ObservedTransaction, bool, error) {
	p := r.plan.Parameters()
	n, _ := p.Nonce.Uint64()
	g, _ := p.GasLimit.Uint64()
	return evm.ObservedTransaction{Selection: r.Selection(), Hash: evm.NewTransactionHash([32]byte{9}), Sender: p.From, To: r.plan.To(), Nonce: n, GasLimit: g, MaxFeePerGas: p.MaxFeePerGas, MaxPriorityFeePerGas: p.MaxPriorityFeePerGas, Value: r.plan.Value(), Data: r.plan.Data()}, true, nil
}
func (r *quotaFinalityRPC) Receipt(context.Context, evm.TransactionHash) (evm.TransactionReceipt, bool, error) {
	return evm.TransactionReceipt{Hash: evm.NewTransactionHash([32]byte{9}), Block: r.head(42).Reference, Succeeded: r.mode != "revert", GasUsed: 21000, EffectiveGasPrice: r.plan.Parameters().MaxFeePerGas}, r.mode != "missing-receipt", nil
}
func quotaSettlementService(t *testing.T, q *quotaFixture, p evm.TransactionPlan, mode string) (*quotaapp.Service, *quotaFinalityRPC) {
	t.Helper()
	rpc := &quotaFinalityRPC{plan: p, mode: mode}
	v, e := chainadapter.NewEvidenceVerifier(rpc, evm.RPCSettings{Selection: p.Header().Binding.Selection, Endpoint: "https://rpc.example.invalid", RequestTimeout: time.Second, QueryTimeout: 5 * time.Second, MaxResponseBytes: 1 << 20, MaxScanBlocks: 32, MaxBlockTransactions: 128, Finality: evm.FinalityConfirmations, Confirmations: 3})
	checkError(t, e, nil)
	q.d.Evidence = v
	s, e := quotaapp.New(q.d)
	checkError(t, e, nil)
	return s, rpc
}
func TestQuotaSettlementOnlyTrustedFinalityConsumesExposure(t *testing.T) {
	for _, mode := range []string{"success", "revert", "confirming", "unobserved", "missing-receipt", "unavailable", "reorg"} {
		t.Run(mode, func(t *testing.T) {
			q := newQuotaFixture(t)
			q.h.activate(t, q.h.fields)
			p, state := reservedQuota(t, q, "settle")
			gate, e := q.service.LocalHDGate(q.lease)
			checkError(t, e, nil)
			_, e = gate.Commit(context.Background(), state, "attempt")
			checkError(t, e, nil)
			s, rpc := quotaSettlementService(t, q, p.Plan, mode)
			before := quotaCounts(t, q.h.f.s)
			record, e := s.Settle(context.Background(), q.lease, p.Job.Ref)
			final := mode == "success" || mode == "revert"
			if !final {
				if e == nil || !reflect.DeepEqual(record, quota.SettlementRecord{}) {
					t.Fatal("nonfinal evidence settled")
				}
				if !reflect.DeepEqual(before, quotaCounts(t, q.h.f.s)) {
					t.Fatal("nonfinal released exposure")
				}
				return
			}
			checkError(t, e, nil)
			if record.EVM.Success != (mode == "success") || record.EVM.ActualGas != quotaNumber("210000") {
				t.Fatal("bad finalized spend")
			}
			calls := rpc.calls
			same, e := s.Settle(context.Background(), q.lease, p.Job.Ref)
			checkError(t, e, nil)
			if !reflect.DeepEqual(record, same) || rpc.calls != calls {
				t.Fatal("settlement not idempotent")
			}
			checkError(t, q.h.f.s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
				v, e := tx.Quota().Get(tx.Context(), p.Job.Ref)
				if e != nil {
					return e
				}
				if v.State != quota.Settled || v.Version != 3 || v.Settlement.Success != (mode == "success") {
					t.Fatal("not settled")
				}
				_, e = tx.Quota().Authorization(tx.Context(), p.Job.Ref)
				return e
			}), nil)
			checkError(t, q.h.f.s.Close(context.Background()), nil)
			q.h.f.s = openStore(t, q.h.f.opts)
			checkError(t, q.h.f.s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error { _, e := tx.Quota().Settlement(tx.Context(), p.Job.Ref); return e }), nil)
		})
	}
}
func TestQuotaSettlementEveryWriteFaultRollsBack(t *testing.T) {
	for _, table := range []string{"quota_heads", "quota_entries", "quota_settlements", "audit_heads", "signed_audit_events", "event_outbox", "critical_journal_heads", "signed_critical_records"} {
		t.Run(table, func(t *testing.T) {
			q := newQuotaFixture(t)
			q.h.activate(t, q.h.fields)
			p, state := reservedQuota(t, q, "settle-fault")
			g, e := q.service.LocalHDGate(q.lease)
			checkError(t, e, nil)
			_, e = g.Commit(context.Background(), state, "attempt")
			checkError(t, e, nil)
			s, _ := quotaSettlementService(t, q, p.Plan, "success")
			before := quotaCounts(t, q.h.f.s)
			event := "INSERT"
			if table == "quota_heads" || table == "quota_entries" || table == "audit_heads" || table == "critical_journal_heads" {
				event = "UPDATE"
			}
			_, e = q.h.f.s.db.Exec("CREATE TRIGGER fail_settle BEFORE " + event + " ON " + table + " BEGIN SELECT RAISE(ABORT,'test'); END")
			checkError(t, e, nil)
			out, e := s.Settle(context.Background(), q.lease, p.Job.Ref)
			if e == nil || !reflect.DeepEqual(out, quota.SettlementRecord{}) {
				t.Fatal("partial settlement")
			}
			if !reflect.DeepEqual(before, quotaCounts(t, q.h.f.s)) {
				t.Fatal("partial settlement committed")
			}
		})
	}
}
func TestQuotaSettlementCommitUnknownReconcilesOriginalRecord(t *testing.T) {
	for _, mode := range []string{"commit", "rollback"} {
		t.Run(mode, func(t *testing.T) {
			q := newQuotaFixture(t)
			q.h.activate(t, q.h.fields)
			p, state := reservedQuota(t, q, "settle-unknown")
			g, e := q.service.LocalHDGate(q.lease)
			checkError(t, e, nil)
			_, e = g.Commit(context.Background(), state, "attempt")
			checkError(t, e, nil)
			s, rpc := quotaSettlementService(t, q, p.Plan, "success")
			// Arm only the WRITE UOW: the initial read must complete normally.
			native := q.h.f.s.connector.native
			q.h.f.s.db.SetMaxIdleConns(0)
			sdeps := q.d
			sdeps.Evidence = armingFinality{base: sdeps.Evidence, rpc: rpc, arm: func() {
				if mode == "commit" {
					q.h.f.s.connector.native = commitAckDriver{native}
				} else {
					q.h.f.s.connector.native = beforeCommitFailureDriver{native}
				}
			}}
			s, e = quotaapp.New(sdeps)
			checkError(t, e, nil)
			out, e := s.Settle(context.Background(), q.lease, p.Job.Ref)
			checkError(t, e, core.ErrCommitUnknown)
			if !reflect.DeepEqual(out, quota.SettlementRecord{}) {
				t.Fatal("published uncertain settlement")
			}
			q.h.f.s.connector.native = native
			e = q.h.f.s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error { _, e := tx.Quota().Settlement(tx.Context(), p.Job.Ref); return e })
			if mode == "commit" {
				checkError(t, e, nil)
			} else {
				checkError(t, e, core.ErrNotFound)
			}
		})
	}
}

type armingFinality struct {
	base interface {
		Verify(context.Context, evm.EvidenceQuery) (evm.ChainEvidence, error)
	}
	rpc *quotaFinalityRPC
	arm func()
}

func (v armingFinality) Verify(ctx context.Context, q evm.EvidenceQuery) (evm.ChainEvidence, error) {
	out, e := v.base.Verify(ctx, q)
	if e == nil {
		v.arm()
	}
	return out, e
}
