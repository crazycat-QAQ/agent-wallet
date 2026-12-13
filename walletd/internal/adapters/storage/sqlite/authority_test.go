//go:build linux || darwin

package sqlite

import (
	"context"
	"errors"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/localfs"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"os"
	"path/filepath"
	"testing"
)

func TestKnownAuthorityLossSurvivesOpenWithoutFlag(t *testing.T) {
	ctx := context.Background()
	for _, role := range []core.NodeRole{core.RolePolicy, core.RoleLocal} {
		t.Run(string(role), func(t *testing.T) {
			opts := storeOptions(t)
			orig := openStore(t, opts)
			if err := orig.Close(ctx); err != nil {
				t.Fatal(err)
			}
			opts.AuthorityLoss = role
			opts.Directory.ExistingOnly = true
			marked := openStore(t, opts)
			if marked.AuthorityStatus(role) != blockedError(role).Error() {
				t.Fatal("missing role-specific status")
			}
			if err := marked.Close(ctx); err != nil {
				t.Fatal(err)
			}
			opts.AuthorityLoss = ""
			again := openStore(t, opts)
			err := again.WithinTransaction(ctx, func(tx storage.TxPorts) error {
				return tx.AuthorityStateRecoveryGuard().CheckSigning(tx.Context(), role)
			})
			if !errors.Is(err, blockedError(role)) {
				t.Fatal("reopen lost fence", err)
			}
		})
	}
}
func TestDeclareLossBeforeDatabaseExists(t *testing.T) {
	ctx := context.Background()
	opts := storeOptions(t)
	opts.Directory.ExistingOnly = true
	opts.AuthorityLoss = core.RolePolicy
	if _, err := Open(ctx, opts); !errors.Is(err, core.ErrPolicyStateRecoveryBlocked) {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(opts.Directory.Path, localfs.DatabaseFileName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("run created a database", err)
	}
	opts.AuthorityLoss = ""
	opts.Directory.ExistingOnly = false
	if s := openStore(t, opts); s.AuthorityStatus(core.RolePolicy) != core.ErrPolicyStateRecoveryBlocked.Error() {
		t.Fatal("new database forgot known loss")
	}
}

func TestLostReservationWithSurvivingAuthorizedAuditBlocks(t *testing.T) {
	q := newQuotaFixture(t)
	q.h.activate(t, q.h.fields)
	ctx := context.Background()
	p := q.h.confirmed(t, evm.TrustedContractCall, "authority-reserved")
	s := q.h.f.s
	ref := p.Job.Ref
	if _, e := q.service.Reserve(ctx, q.lease, ref); e != nil {
		t.Fatal(e)
	}
	check := func(want string) {
		t.Helper()
		if e := s.VerifyAuthorityState(ctx, ref.Wallet.InstanceID, core.RoleLocal, ref.Environment, nil); e != nil {
			t.Fatal(e)
		}
		if got := s.AuthorityStatus(core.RoleLocal); got != want {
			t.Fatalf("authority state %q, want %q", got, want)
		}
	}
	check("")
	// A logically consistent partial restore can omit the reservation, quota head
	// and authorization receipt together. The independently signed audit survives.
	for _, table := range []string{"authorization_receipts", "quota_entries", "quota_heads"} {
		if _, e := s.db.Exec("DELETE FROM "+table+" WHERE instance_id=?", ref.Wallet.InstanceID); e != nil {
			t.Fatal(e)
		}
	}
	check(core.ErrLocalStateRecoveryBlocked.Error())
}
