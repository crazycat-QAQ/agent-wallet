//go:build linux || darwin

package sqlite

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"os"
	"os/exec"
	"testing"
	"time"
)

func seedReplayOwner(t *testing.T, s *Store) identitymodel.InstanceIdentityRecord {
	t.Helper()
	seedIdentityParents(t, s)
	b, r := identityFixtures()
	checkError(t, s.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error {
		c := tx.Context()
		if e := tx.InstanceIdentity().CreateBinding(c, b); e != nil {
			return e
		}
		if e := tx.InstanceIdentity().CreateIdentity(c, r); e != nil {
			return e
		}
		if e := tx.Replay().InitializeOwnerChain(c, r.InstanceID); e != nil {
			return e
		}
		p, e := tx.Instances().Get(c, r.InstanceID)
		if e != nil {
			return e
		}
		p.State = domaincore.InstanceInitialized
		p.OwnerPublicKeyVersion = 1
		p.Version++
		p.UpdatedAt = r.CreatedAt
		if e = tx.Instances().CompareAndSet(c, 1, p); e != nil {
			return e
		}
		op, e := tx.Operations().Get(c, domaincore.OperationRef{Scope: domaincore.OperationScope{InstanceID: r.InstanceID}, OperationID: r.OperationID})
		if e != nil {
			return e
		}
		op.State = domaincore.OperationSucceeded
		op.Version++
		op.UpdatedAt = r.CreatedAt
		op.Result, e = json.Marshal(r)
		if e != nil {
			return e
		}
		if e = tx.Operations().CompareAndSet(c, 1, op); e != nil {
			return e
		}
		return tx.Wallets().Create(c, repoWallet("a"))
	}), nil)
	return r
}

func TestReplayProcessHelper(t *testing.T) {
	path := os.Getenv("WALLETD_REPLAY_HELPER_PATH")
	if path == "" {
		return
	}
	opts := storeOptions(t)
	opts.Directory.Path = path
	s := openStore(t, opts)
	receipt := seedReplayOwner(t, s)
	r := replayRecordFixture()
	r.Subject.WalletID = ""
	r.Subject.Kind = identitymodel.PrincipalOwner
	r.Subject.PrincipalID = "instance-1"
	r.Domain = identitymodel.DomainOwnerCommand
	r.Proof.SessionID = ""
	r.Proof.Sequence = 2
	r.Proof.PreviousCommandHash = receipt.OwnerCommandHash
	phase := os.Getenv("WALLETD_REPLAY_HELPER_PHASE")
	checkError(t, s.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error {
		c := tx.Context()
		if e := createReplayAssociation(c, tx, r); e != nil {
			return e
		}
		if e := tx.Replay().Consume(c, r); e != nil {
			return e
		}
		w, e := tx.Wallets().Get(c, repoWallet("a").Ref)
		if e != nil {
			return e
		}
		w.State = domaincore.WalletMaterialStaged
		w.RecordVersion = bump(w.RecordVersion)
		if e = tx.Wallets().CompareAndSet(c, 1, w); e != nil {
			return e
		}
		op, e := tx.Operations().Get(c, domaincore.OperationRef{Scope: r.Idempotency.Scope, OperationID: r.OperationID})
		if e != nil {
			return e
		}
		op.State = domaincore.OperationRunning
		op.RecordVersion = bump(op.RecordVersion)
		if e = tx.Operations().CompareAndSet(c, 1, op); e != nil {
			return e
		}
		op.State = domaincore.OperationSucceeded
		op.Result = []byte(`{"ok":true}`)
		op.RecordVersion = bump(op.RecordVersion)
		if e = tx.Operations().CompareAndSet(c, 2, op); e != nil {
			return e
		}
		if phase == "before" {
			fmt.Println("READY")
			_, _ = os.Stdin.Read(make([]byte, 1))
		}
		return nil
	}), nil)
	if phase == "after" {
		fmt.Println("READY")
		_, _ = os.Stdin.Read(make([]byte, 1))
	}
}

func TestReplayProcessKillPreservesAtomicEffectsAndHead(t *testing.T) {
	for _, phase := range []string{"before", "after"} {
		t.Run(phase, func(t *testing.T) {
			opts := storeOptions(t)
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestReplayProcessHelper$")
			cmd.Env = append(os.Environ(), "WALLETD_REPLAY_HELPER_PATH="+opts.Directory.Path, "WALLETD_REPLAY_HELPER_PHASE="+phase)
			out, e := cmd.StdoutPipe()
			checkError(t, e, nil)
			in, e := cmd.StdinPipe()
			checkError(t, e, nil)
			defer in.Close()
			checkError(t, cmd.Start(), nil)
			t.Cleanup(func() {
				if cmd.ProcessState == nil {
					_ = cmd.Process.Kill()
					_ = cmd.Wait()
				}
			})
			line, e := bufio.NewReader(out).ReadString('\n')
			if e != nil || line != "READY\n" {
				t.Fatalf("replay helper not ready: %q %v", line, e)
			}
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			s := openStore(t, opts)
			want := 0
			if phase == "after" {
				want = 1
			}
			for _, table := range []string{"authenticated_operation_records", "authenticated_idempotency_records", "replay_records"} {
				countBusiness(t, s, table, want)
			}
			checkError(t, s.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error {
				c := tx.Context()
				h, e := tx.Replay().GetOwnerHead(c, "instance-1")
				if e != nil {
					return e
				}
				w, e := tx.Wallets().Get(c, repoWallet("a").Ref)
				if e != nil {
					return e
				}
				if h.Sequence != uint64(1+want) || h.Version != domaincore.StateVersion(1+want) || w.Version != domaincore.StateVersion(1+want) {
					t.Fatal("kill left partial chain/business effect")
				}
				return nil
			}), nil)
			checkError(t, s.IntegrityCheck(context.Background()), nil)
		})
	}
}
