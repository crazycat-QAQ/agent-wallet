package pairing

import (
	"context"
	"errors"
	"testing"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	p "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/policy"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/replacement"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

type spendQuotaTx struct {
	storage.TxPorts
	storage.QuotaRepository
	snapshots, checks int
	fail              error
}

func (tx *spendQuotaTx) Quota() storage.QuotaRepository { return tx }
func (tx *spendQuotaTx) Snapshot(_ context.Context, scope quota.Scope) (quota.Snapshot, error) {
	tx.snapshots++
	s := quota.Snapshot{Head: quota.Head{Scope: scope, Count: 2}}
	for _, id := range []string{"R8", "R9"} {
		s.Entries = append(s.Entries, quota.Entry{Ref: job.JobRef{Wallet: scope.Wallet, Environment: scope.Environment, RequestID: id}, State: quota.Settled})
	}
	return s, nil
}
func (tx *spendQuotaTx) Verify(context.Context, job.JobRef) error {
	tx.checks++
	return tx.fail
}

type missingSpendReceipt struct{ storage.PeeringRepository }

func (tx *spendQuotaTx) Peering() storage.PeeringRepository { return missingSpendReceipt{} }
func (missingSpendReceipt) Get(context.Context, core.InstanceID, p.Kind, string) (p.SignedRecord, error) {
	return p.SignedRecord{}, core.ErrNotFound
}

func TestReserveSpendReusesVerifiedGrantLedger(t *testing.T) {
	c := context.Background()
	tx := &spendQuotaTx{}
	v := SignAuthorization{Variant: &variantOrigin{Kind: replacement.Cancel}}
	v.Entry.Ref = job.JobRef{Wallet: core.WalletRef{InstanceID: "B", WalletID: "W1"}, Environment: "test", RequestID: "R9a"}
	// Owner grant checks have already verified all rows. A settled nonce
	// in that snapshot must still prevent a new reservation.
	snap, err := verifiedQuota(c, tx, quota.ScopeOf(v.Entry.Ref))
	if err != nil {
		t.Fatal(err)
	}
	s := &Sessions{}
	spend := &spendTx{tx: tx, grantQuota: &snap}
	_, err = s.reserveSpend(c, spend, p.Head{}, p.SignedRecord{}, v, policy.Rules{}, nil, [32]byte{}, [32]byte{})
	if !errors.Is(err, core.ErrInvalidTransition) || tx.snapshots != 1 || tx.checks != 2 {
		t.Fatalf("snapshots=%d verifications=%d err=%v", tx.snapshots, tx.checks, err)
	}
	if spend.grantQuota != nil {
		t.Fatal("verified grant ledger was not consumed")
	}

	// A new transaction must verify again, even for the same request.
	next := &spendQuotaTx{fail: core.ErrStorageFailure}
	_, err = s.reserveSpend(c, &spendTx{tx: next}, p.Head{}, p.SignedRecord{}, v, policy.Rules{}, nil, [32]byte{}, [32]byte{})
	if !errors.Is(err, core.ErrStorageFailure) || next.snapshots != 1 || next.checks != 1 {
		t.Fatal("skipped ledger verification", err)
	}

	// A snapshot for another wallet cannot authorize the reservation.
	snap.Head.Scope.Wallet.WalletID = "W2"
	_, err = s.reserveSpend(c, &spendTx{tx: tx, grantQuota: &snap}, p.Head{}, p.SignedRecord{}, v, policy.Rules{}, nil, [32]byte{}, [32]byte{})
	if !errors.Is(err, core.ErrScopeMismatch) {
		t.Fatal("wrong wallet", err)
	}
}
