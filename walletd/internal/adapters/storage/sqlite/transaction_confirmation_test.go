//go:build linux || darwin

package sqlite

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	appauth "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/auth"
	app "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/transaction"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	signingmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/signing"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	authports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/auth"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"sync"
	"testing"
	"time"
)

func confirmService(t *testing.T, f *prepareFixture, now *time.Time) *app.EVMConfirmer {
	t.Helper()
	cc, e := canonical.NewEVMConfirmationCodec()
	checkError(t, e, nil)
	d := f.deps
	clock := d.Now
	if now != nil {
		clock = func() time.Time { return *now }
	}
	service, e := app.NewEVMConfirmer(app.EVMConfirmDependencies{Store: f.s, Authenticate: d.Authenticate, Authorize: d.Authorize, Replay: d.Replay, Confirmations: cc, Intents: d.Intents, Plans: d.Plans, Native: d.Native, ERC20: d.ERC20, Contract: d.Contract, Signatures: d.Signatures, Capabilities: d.Capabilities, Now: clock})
	checkError(t, e, nil)
	return service
}
func signConfirmation(t *testing.T, f *prepareFixture, q evm.ConfirmRequest) evm.ConfirmRequest {
	t.Helper()
	cc, e := canonical.NewEVMConfirmationCodec()
	checkError(t, e, nil)
	q.Proof.Message.Header.BodyHash, e = cc.HashConfirmation(q.Body)
	checkError(t, e, nil)
	h, e := f.codec.HashAgentRequest(q.Proof.Message)
	checkError(t, e, nil)
	q.Proof.Signature = identity.MessageSignature(ed25519.Sign(f.private, h[:]))
	return q
}
func confirmationRequest(t *testing.T, f *prepareFixture, r evm.PreparedRecord, idem string) evm.ConfirmRequest {
	t.Helper()
	q := f.request(t, r.Intent, idem)
	f.sequence--
	proof := q.Proof
	proof.Message.Header.BodyType = evm.ConfirmBodyType
	proof.Message.Replay.SessionID = "confirm-" + idem
	proof.Message.Replay.MessageID = "confirm-message-" + idem
	proof.Message.Replay.Sequence = 1
	return signConfirmation(t, f, evm.ConfirmRequest{Body: evm.ConfirmBody{Ref: r.Job.Ref, Plan: r.Plan, NonceGeneration: r.NonceGeneration, JobVersion: r.Job.Version, ValidUntil: r.ValidUntil}, Proof: proof})
}
func confirmFixture(t *testing.T) *prepareFixture {
	return newPrepareFixtureWithScopes(t, []string{"transaction.cancel", "transaction.confirm", "transaction.prepare"})
}
func assertConfirmationCount(t *testing.T, f *prepareFixture, want int) {
	t.Helper()
	for _, table := range []string{"transaction_confirmations", "transaction_confirmation_events"} {
		var n int
		checkError(t, f.s.db.QueryRow("SELECT count(*) FROM "+table).Scan(&n), nil)
		if n != want {
			t.Fatalf("%s count %d want %d", table, n, want)
		}
	}
}
func TestConfirmThreePlansIncludingMaximumCalldata(t *testing.T) {
	f := confirmFixture(t)
	ctx := context.Background()
	service := confirmService(t, f, nil)
	for i, kind := range []evm.OperationKind{evm.NativeTransfer, evm.ERC20Transfer, evm.TrustedContractCall} {
		p, e := f.service.Prepare(ctx, f.request(t, f.intent(t, kind, evm.MaxCalldataBytes), fmt.Sprintf("prepare-%d", i)))
		checkError(t, e, nil)
		before, e := f.plans.EncodePlan(p.Plan)
		checkError(t, e, nil)
		q := confirmationRequest(t, f, p, fmt.Sprintf("confirmation-%d", i))
		calls := f.rpc.calls
		f.rpc.failure = evm.ErrRPCUnavailable
		out, e := service.Confirm(ctx, q)
		checkError(t, e, nil)
		if out.Job.State != model.AgentConfirmed || out.Job.PlanState != model.PlanConfirmed || out.Job.Version != 3 || out.Job.Plan != p.Job.Plan || out.Receipt.NonceGeneration != p.NonceGeneration || out.Receipt.ProofHash != out.Job.ConfirmationProofHash {
			t.Fatal("wrong confirmation")
		}
		repeated, e := service.Confirm(ctx, q)
		checkError(t, e, nil)
		if repeated != out {
			t.Fatal("retry changed result")
		}
		if f.rpc.calls != calls {
			t.Fatal("Confirm queried RPC")
		}
		checkError(t, f.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
			original, e := tx.Transactions().GetPrepared(tx.Context(), p.Job.Ref)
			if e != nil {
				return e
			}
			after, e := f.plans.EncodePlan(original.Plan)
			if e != nil {
				return e
			}
			if original.Job != p.Job || !bytes.Equal(before, after) {
				t.Fatal("Prepare snapshot changed")
			}
			return nil
		}), nil)
		var size int
		checkError(t, f.s.db.QueryRow("SELECT length(result) FROM authenticated_operation_records WHERE operation_id=?", out.Receipt.Operation.OperationID).Scan(&size), nil)
		if size > 4096 {
			t.Fatal("operation copied full Plan")
		}
		f.rpc.failure = nil
	}
	assertConfirmationCount(t, f, 3)
}
func TestConfirmFreshProofAndNewIdempotencyKeepOriginalEvidence(t *testing.T) {
	qf := newQuotaFixture(t)
	qf.h.activate(t, qf.h.fields)
	f := qf.h.f
	ctx := context.Background()
	p, e := f.service.Prepare(ctx, f.request(t, f.intent(t, evm.NativeTransfer, 0), "p"))
	checkError(t, e, nil)
	q := confirmationRequest(t, f, p, "confirm")
	service := confirmService(t, f, nil)
	first, e := service.Confirm(ctx, q)
	checkError(t, e, nil)
	fresh := q
	fresh.Proof.Message.Replay.MessageID = "fresh-message"
	fresh.Proof.Message.Replay.SessionID = "fresh-session"
	fresh = signConfirmation(t, f, fresh)
	for _, retry := range []evm.ConfirmRequest{fresh, confirmationRequest(t, f, p, "another-idem")} {
		again, e := service.Confirm(ctx, retry)
		checkError(t, e, nil)
		if again != first {
			t.Fatal("fresh proof replaced original confirmation")
		}
	}
	assertConfirmationCount(t, f, 1)
	// Advance through the real quota Gate; generic Job CAS cannot bypass it.
	_, e = qf.service.Reserve(ctx, qf.lease, p.Job.Ref)
	checkError(t, e, nil)
	state, e := qf.service.Resolve(ctx, signingmodel.SigningReference{Wallet: p.Job.Ref.Wallet, RequestID: p.Job.Ref.RequestID})
	checkError(t, e, nil)
	gate, e := qf.service.LocalHDGate(qf.lease)
	checkError(t, e, nil)
	_, e = gate.Commit(ctx, state, "attempt")
	checkError(t, e, nil)
	var next model.Job
	checkError(t, f.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		var e error
		next, e = tx.Transactions().GetJob(tx.Context(), p.Job.Ref)
		return e
	}), nil)
	again, e := service.Confirm(ctx, q)
	checkError(t, e, nil)
	if again.Receipt != first.Receipt || again.Job != next {
		t.Fatal("retry rewound job")
	}
}
func TestConfirmRejectsChangedPlanAndBinding(t *testing.T) {
	for _, change := range []string{"nonce", "fee", "calldata", "generation", "deadline", "request", "signature", "unbound-body"} {
		t.Run(change, func(t *testing.T) {
			f := confirmFixture(t)
			ctx := context.Background()
			p, e := f.service.Prepare(ctx, f.request(t, f.intent(t, evm.TrustedContractCall, 4), "p"))
			checkError(t, e, nil)
			q := confirmationRequest(t, f, p, "bad")
			params := p.Plan.Parameters()
			fields, e := p.Plan.TrustedContractCall()
			checkError(t, e, nil)
			switch change {
			case "nonce":
				params.Nonce, _ = evm.NewNonce(8)
				q.Body.Plan, e = evm.NewTrustedContractCallPlan(p.Plan.Header(), params, fields)
			case "fee":
				params.MaxFeePerGas, _ = evm.ParseUint256("11")
				q.Body.Plan, e = evm.NewTrustedContractCallPlan(p.Plan.Header(), params, fields)
			case "calldata":
				fields.Data, _ = evm.NewCalldata([]byte{1, 2, 3})
				q.Body.Plan, e = evm.NewTrustedContractCallPlan(p.Plan.Header(), params, fields)
			case "generation":
				q.Body.NonceGeneration++
			case "deadline":
				q.Body.ValidUntil = q.Body.ValidUntil.Add(time.Second)
			case "request":
				q.Body.Ref.RequestID = "another-job"
			}
			checkError(t, e, nil)
			if change != "unbound-body" {
				q = signConfirmation(t, f, q)
			} else {
				q.Body.NonceGeneration++
			}
			if change == "signature" {
				q.Proof.Signature[0] ^= 1
			}
			_, e = confirmService(t, f, nil).Confirm(ctx, q)
			if e == nil {
				t.Fatal("tampered confirmation accepted")
			}
			assertConfirmationCount(t, f, 0)
			var allocations int
			checkError(t, f.s.db.QueryRow("SELECT count(*) FROM nonce_allocations").Scan(&allocations), nil)
			if allocations != 1 {
				t.Fatal("Confirm allocated nonce")
			}
		})
	}
}
func TestConfirmCanceledReusedAndExpiredCannotRevive(t *testing.T) {
	for _, mode := range []string{"cancel-before", "cancel-after", "expire-before", "expire-after"} {
		t.Run(mode, func(t *testing.T) {
			f := confirmFixture(t)
			ctx := context.Background()
			r, e := f.service.Prepare(ctx, f.request(t, f.intent(t, evm.NativeTransfer, 0), "a"))
			checkError(t, e, nil)
			q := confirmationRequest(t, f, r, "confirm-a")
			service := confirmService(t, f, nil)
			target := r
			if mode == "cancel-after" || mode == "expire-after" {
				confirmed, e := service.Confirm(ctx, q)
				checkError(t, e, nil)
				target.Job = confirmed.Job
			}
			reason := evm.AbortCancel
			now := time.Now().UTC()
			if mode == "expire-before" || mode == "expire-after" {
				reason = evm.AbortExpire
				now = r.ValidUntil
			}
			abort := abortRequest(t, f, target, reason, "abort-a")
			_, e = abortService(t, f, &now).Abort(ctx, abort)
			checkError(t, e, nil)
			c, e := f.service.Prepare(ctx, f.request(t, r.Intent, "c"))
			checkError(t, e, nil)
			if c.NonceGeneration != 2 {
				t.Fatal("slot not reused")
			}
			_, e = service.Confirm(ctx, q)
			checkError(t, e, core.ErrInvalidTransition)
			newProof := confirmationRequest(t, f, r, "late-confirm-a")
			_, e = service.Confirm(ctx, newProof)
			checkError(t, e, core.ErrInvalidTransition)
			checkError(t, f.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
				job, e := tx.Transactions().GetJob(tx.Context(), c.Job.Ref)
				if e == nil && job != c.Job {
					t.Fatal("old proof modified C")
				}
				return e
			}), nil)
		})
	}
}
func TestConfirmDeadlineWithoutCleanupAndMissingScope(t *testing.T) {
	f := confirmFixture(t)
	ctx := context.Background()
	r, e := f.service.Prepare(ctx, f.request(t, f.intent(t, evm.NativeTransfer, 0), "a"))
	checkError(t, e, nil)
	q := confirmationRequest(t, f, r, "past")
	now := r.ValidUntil
	_, e = confirmService(t, f, &now).Confirm(ctx, q)
	checkError(t, e, core.ErrInvalidTransition)
	assertConfirmationCount(t, f, 0)
	other := newPrepareFixture(t)
	p, e := other.service.Prepare(ctx, other.request(t, other.intent(t, evm.NativeTransfer, 0), "no-scope"))
	checkError(t, e, nil)
	_, e = confirmService(t, other, nil).Confirm(ctx, confirmationRequest(t, other, p, "denied"))
	checkError(t, e, core.ErrAuthorizationDenied)
}

type confirmReplayHook struct {
	base authports.ReplayGuard
	hook func()
	once sync.Once
}

func (h *confirmReplayHook) Execute(ctx context.Context, p identity.PrincipalContext, q identity.ReplayExecution, effect authports.ReplayEffect) (identity.ReplayResult, error) {
	h.once.Do(h.hook)
	return h.base.Execute(ctx, p, q, effect)
}
func TestConfirmRevalidatesLiveIdentityAndWalletBeforeEffect(t *testing.T) {
	for _, mode := range []string{"revoked", "locked"} {
		t.Run(mode, func(t *testing.T) {
			f := confirmFixture(t)
			ctx := context.Background()
			r, e := f.service.Prepare(ctx, f.request(t, f.intent(t, evm.NativeTransfer, 0), "a"))
			checkError(t, e, nil)
			f.deps.Replay = &confirmReplayHook{base: f.deps.Replay, hook: func() {
				checkError(t, f.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
					if mode == "revoked" {
						a, e := tx.Identity().GetAgent(tx.Context(), f.agent.Ref)
						if e != nil {
							return e
						}
						v := a.Version
						a.Status = identity.CredentialRevoked
						a.RecordVersion = bump(a.RecordVersion)
						return tx.Identity().CompareAndSetAgent(tx.Context(), v, a)
					}
					w, e := tx.Wallets().Get(tx.Context(), r.Job.Ref.Wallet)
					if e != nil {
						return e
					}
					v := w.Version
					w.State = core.WalletLocked
					w.RecordVersion = bump(w.RecordVersion)
					return tx.Wallets().CompareAndSet(tx.Context(), v, w)
				}), nil)
			}}
			_, e = confirmService(t, f, nil).Confirm(ctx, confirmationRequest(t, f, r, "revoked-confirm"))
			if e == nil {
				t.Fatal("changed authority accepted")
			}
			assertConfirmationCount(t, f, 0)
		})
	}
}
func TestConfirmFaultsRollBackAndCommitUnknownRetries(t *testing.T) {
	for _, mode := range []string{"commit", "rollback", "panic", "error", "job", "record", "event"} {
		t.Run(mode, func(t *testing.T) {
			f := confirmFixture(t)
			ctx := context.Background()
			r, e := f.service.Prepare(ctx, f.request(t, f.intent(t, evm.NativeTransfer, 0), "a"))
			checkError(t, e, nil)
			q := confirmationRequest(t, f, r, "fault-confirm")
			if mode == "job" || mode == "record" || mode == "event" {
				table := "transaction_jobs_v2"
				verb := "UPDATE"
				if mode == "record" {
					table = "transaction_confirmations"
					verb = "INSERT"
				}
				if mode == "event" {
					table = "transaction_confirmation_events"
					verb = "INSERT"
				}
				_, e = f.s.db.Exec("CREATE TRIGGER fail_confirm BEFORE " + verb + " ON " + table + " BEGIN SELECT RAISE(ABORT,'injected'); END")
				checkError(t, e, nil)
			} else {
				f.deps.Replay = &prepareReplayFault{base: f.deps.Replay, store: f.s, mode: mode, armed: true}
			}
			service := confirmService(t, f, nil)
			panicked := false
			func() {
				defer func() {
					if v := recover(); v != nil {
						panicked = true
						if mode != "panic" {
							panic(v)
						}
					}
				}()
				out, e := service.Confirm(ctx, q)
				if e == nil || out != (evm.ConfirmationOutcome{}) {
					t.Fatal("false confirmation success")
				}
				if mode == "commit" || mode == "rollback" {
					checkError(t, e, core.ErrCommitUnknown)
				}
			}()
			if panicked != (mode == "panic") {
				t.Fatal("panic swallowed")
			}
			want := 0
			if mode == "commit" {
				want = 1
			}
			assertConfirmationCount(t, f, want)
			if mode == "job" || mode == "record" || mode == "event" {
				_, e = f.s.db.Exec("DROP TRIGGER fail_confirm")
				checkError(t, e, nil)
			}
			out, e := service.Confirm(ctx, q)
			checkError(t, e, nil)
			if out.Job.Version != 3 {
				t.Fatal("retry advanced twice")
			}
			assertConfirmationCount(t, f, 1)
		})
	}
}
func TestConfirmConcurrentDuplicatesAndAbortRace(t *testing.T) {
	for _, mode := range []string{"duplicates", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			f := confirmFixture(t)
			ctx := context.Background()
			r, e := f.service.Prepare(ctx, f.request(t, f.intent(t, evm.NativeTransfer, 0), "a"))
			checkError(t, e, nil)
			q := confirmationRequest(t, f, r, "concurrent")
			service := confirmService(t, f, nil)
			aborter := abortService(t, f, nil)
			abort := abortRequest(t, f, r, evm.AbortCancel, "cancel")
			n := 8
			if mode == "cancel" {
				n = 2
			}
			errs := make([]error, n)
			outs := make([]evm.ConfirmationOutcome, n)
			start := make(chan struct{})
			var wg sync.WaitGroup
			for i := range n {
				wg.Add(1)
				go func(i int) {
					defer wg.Done()
					<-start
					for attempt := 0; attempt < 500; attempt++ {
						if mode == "cancel" && i == 1 {
							_, errs[i] = aborter.Abort(ctx, abort)
						} else {
							outs[i], errs[i] = service.Confirm(ctx, q)
						}
						if !errors.Is(errs[i], core.ErrTransactionInUse) && !errors.Is(errs[i], core.ErrAuthenticationUnavailable) && !errors.Is(errs[i], core.ErrAuthorizationUnavailable) && !errors.Is(errs[i], core.ErrReplayUnavailable) {
							return
						}
						time.Sleep(time.Duration(1+(attempt*7+i*11)%19) * time.Millisecond)
					}
				}(i)
			}
			close(start)
			wg.Wait()
			if mode == "cancel" {
				if (errs[0] == nil) == (errs[1] == nil) {
					t.Fatalf("expected one winner: %v", errs)
				}
			} else {
				for i, e := range errs {
					checkError(t, e, nil)
					if outs[i] != outs[0] {
						t.Fatal("duplicate result changed")
					}
				}
				assertConfirmationCount(t, f, 1)
			}
		})
	}
}

func rebindConfirmationFixture(t *testing.T, f *prepareFixture, s *Store) {
	t.Helper()
	f.s = s
	f.deps.Store = s
	opts := appauth.AuthenticationOptions{InstanceID: f.source.Ref.Wallet.InstanceID, NodeRole: core.RoleLocal}
	var e error
	f.deps.Authenticate, e = appauth.NewAuthenticators(s, f.codec, f.deps.Signatures, opts)
	checkError(t, e, nil)
	f.deps.Authorize, e = appauth.NewAPIAuthorizer(s, opts)
	checkError(t, e, nil)
	f.deps.Replay, e = appauth.NewReplayGuard(s, opts)
	checkError(t, e, nil)
}
func TestConfirmRestartRetainsOriginalProofAndCurrentState(t *testing.T) {
	f := confirmFixture(t)
	ctx := context.Background()
	r, e := f.service.Prepare(ctx, f.request(t, f.intent(t, evm.ERC20Transfer, 0), "a"))
	checkError(t, e, nil)
	q := confirmationRequest(t, f, r, "restart")
	first, e := confirmService(t, f, nil).Confirm(ctx, q)
	checkError(t, e, nil)
	var original []byte
	checkError(t, f.s.db.QueryRow("SELECT body FROM transaction_confirmations").Scan(&original), nil)
	checkError(t, f.s.Close(ctx), nil)
	rebindConfirmationFixture(t, f, openStore(t, f.opts))
	again, e := confirmService(t, f, nil).Confirm(ctx, q)
	checkError(t, e, nil)
	if first != again {
		t.Fatal("restart changed original confirmation")
	}
	var restored []byte
	checkError(t, f.s.db.QueryRow("SELECT body FROM transaction_confirmations").Scan(&restored), nil)
	if !bytes.Equal(original, restored) {
		t.Fatal("rewrote signed body")
	}
	assertConfirmationCount(t, f, 1)
	// Revocation must also block the already-committed Replay path.
	checkError(t, f.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		a, e := tx.Identity().GetAgent(tx.Context(), f.agent.Ref)
		if e != nil {
			return e
		}
		v := a.Version
		a.Status = identity.CredentialRevoked
		a.RecordVersion = bump(a.RecordVersion)
		return tx.Identity().CompareAndSetAgent(tx.Context(), v, a)
	}), nil)
	out, e := confirmService(t, f, nil).Confirm(ctx, q)
	if e == nil || out != (evm.ConfirmationOutcome{}) {
		t.Fatal("revoked retry disclosed confirmation")
	}
}
func TestConfirmReopenPreservesPreparedDeadlineAndNonce(t *testing.T) {
	f := confirmFixture(t)
	ctx := context.Background()
	r, e := f.service.Prepare(ctx, f.request(t, f.intent(t, evm.NativeTransfer, 0), "before-reopen"))
	checkError(t, e, nil)
	var receipt []byte
	checkError(t, f.s.db.QueryRow("SELECT result FROM authenticated_operation_records WHERE operation_id=?", r.Operation.OperationID).Scan(&receipt), nil)
	q := confirmationRequest(t, f, r, "after-reopen")
	rebindConfirmationFixture(t, f, reopenBaselineStore(t, f.s, f.opts))
	assertConfirmationCount(t, f, 0)
	checkError(t, f.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		restored, e := tx.Transactions().GetPrepared(tx.Context(), r.Job.Ref)
		if e != nil {
			return e
		}
		if restored.Job != r.Job || !restored.ValidUntil.Equal(r.ValidUntil) || restored.NonceGeneration != r.NonceGeneration || !restored.Plan.Equal(r.Plan) {
			t.Fatal("reopen altered Prepare")
		}
		return nil
	}), nil)
	confirmed, e := confirmService(t, f, nil).Confirm(ctx, q)
	checkError(t, e, nil)
	if confirmed.Job.Ref != r.Job.Ref || confirmed.Receipt.NonceGeneration != 1 {
		t.Fatal("created a second job")
	}
	var after []byte
	checkError(t, f.s.db.QueryRow("SELECT result FROM authenticated_operation_records WHERE operation_id=?", r.Operation.OperationID).Scan(&after), nil)
	if !bytes.Equal(receipt, after) {
		t.Fatal("old operation changed")
	}
	var n int
	checkError(t, f.s.db.QueryRow("SELECT count(*) FROM nonce_allocations").Scan(&n), nil)
	if n != 1 {
		t.Fatal("allocated during confirmation after reopen")
	}
}
func TestConfirmStoredEvidenceDamageFailsClosed(t *testing.T) {
	for _, damage := range []string{"proof", "event", "body", "operation", "table"} {
		t.Run(damage, func(t *testing.T) {
			f := confirmFixture(t)
			ctx := context.Background()
			r, e := f.service.Prepare(ctx, f.request(t, f.intent(t, evm.NativeTransfer, 0), "a"))
			checkError(t, e, nil)
			q := confirmationRequest(t, f, r, "confirm")
			service := confirmService(t, f, nil)
			first, e := service.Confirm(ctx, q)
			checkError(t, e, nil)
			switch damage {
			case "proof":
				_, e = f.s.db.Exec("UPDATE transaction_confirmations SET proof=x'00'")
			case "event":
				_, e = f.s.db.Exec("UPDATE transaction_confirmation_events SET proof_hash=?", bytes.Repeat([]byte{2}, 32))
			case "body":
				_, e = f.s.db.Exec("UPDATE transaction_confirmations SET body=x'a0'")
			case "operation":
				_, e = f.s.db.Exec("UPDATE authenticated_operation_records SET result=? WHERE operation_id=?", []byte("{}"), first.Receipt.Operation.OperationID)
			case "table":
				_, e = f.s.db.Exec("ALTER TABLE transaction_confirmations RENAME TO hidden_confirmations")
			}
			checkError(t, e, nil)
			_, e = service.Confirm(ctx, q)
			if e == nil {
				t.Fatal("corrupt proof accepted")
			}
			out, e := func() (evm.ConfirmationRecord, error) {
				var out evm.ConfirmationRecord
				err := f.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
					var e error
					out, e = tx.Transactions().GetConfirmation(tx.Context(), r.Job.Ref)
					return e
				})
				return out, err
			}()
			checkError(t, e, core.ErrStorageFailure)
			if out.Job != (model.Job{}) {
				t.Fatal("partial evidence escaped")
			}
		})
	}
}
func TestConfirmReplacementAgentCannotTakeOriginalJob(t *testing.T) {
	f := confirmFixture(t)
	ctx := context.Background()
	r, e := f.service.Prepare(ctx, f.request(t, f.intent(t, evm.NativeTransfer, 0), "a"))
	checkError(t, e, nil)
	q := confirmationRequest(t, f, r, "new-agent")
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{87}, 32))
	defer clear(key)
	other := f.agent
	other.Ref.AgentID = "replacement-agent"
	other.BindingVersion = 2
	other.Key.PublicKey = identity.IdentityPublicKey(key[32:])
	other.Key.KeyID = identity.IdentityKeyID(other.Key.PublicKey)
	checkError(t, f.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		old, e := tx.Identity().GetAgent(tx.Context(), f.agent.Ref)
		if e != nil {
			return e
		}
		v := old.Version
		old.Status = identity.CredentialRevoked
		old.RecordVersion = bump(old.RecordVersion)
		if e = tx.Identity().CompareAndSetAgent(tx.Context(), v, old); e != nil {
			return e
		}
		return tx.Identity().CreateAgent(tx.Context(), other)
	}), nil)
	q.Proof.Message.AgentID = other.Ref.AgentID
	q.Proof.Message.Header.KeyID = other.Key.KeyID
	h, e := f.codec.HashAgentRequest(q.Proof.Message)
	checkError(t, e, nil)
	q.Proof.Signature = identity.MessageSignature(ed25519.Sign(key, h[:]))
	_, e = confirmService(t, f, nil).Confirm(ctx, q)
	checkError(t, e, core.ErrScopeMismatch)
	assertConfirmationCount(t, f, 0)
}
func TestConfirmWriteFailurePoisonsIgnoredError(t *testing.T) {
	f := confirmFixture(t)
	ctx := context.Background()
	r, e := f.service.Prepare(ctx, f.request(t, f.intent(t, evm.NativeTransfer, 0), "a"))
	checkError(t, e, nil)
	q := confirmationRequest(t, f, r, "ignored")
	p, e := f.deps.Authenticate.VerifyAgentRequest(ctx, q.Proof)
	checkError(t, e, nil)
	checkError(t, f.deps.Authorize.Authorize(ctx, p, identity.ActionTransactionConfirm, q.Proof.Message.Header.Resource), nil)
	_, e = f.s.db.Exec("CREATE TRIGGER fail_confirm BEFORE INSERT ON transaction_confirmation_events BEGIN SELECT RAISE(ABORT,'injected'); END")
	checkError(t, e, nil)
	_, e = f.deps.Replay.Execute(ctx, p, identity.ReplayExecution{OperationID: "ignored-confirm", BodyType: evm.ConfirmBodyType, BodyHash: q.Proof.Message.Header.BodyHash}, func(c context.Context, tx storage.TxPorts, op core.OperationRef) ([]byte, error) {
		_, err := tx.Transactions().Confirm(c, q, op, time.Now().UTC(), false)
		if err == nil {
			t.Fatal("no injected failure")
		}
		return []byte("{}"), nil
	})
	checkError(t, e, core.ErrStorageFailure)
	assertConfirmationCount(t, f, 0)
	checkError(t, f.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		current, e := tx.Transactions().GetJob(tx.Context(), r.Job.Ref)
		if e == nil && current != r.Job {
			t.Fatal("partial job transition")
		}
		return e
	}), nil)
}

func TestConfirmCancellationBetweenPreflightAndReplayBlocksPublication(t *testing.T) {
	for _, alreadyConfirmed := range []bool{false, true} {
		t.Run(fmt.Sprint(alreadyConfirmed), func(t *testing.T) {
			f := confirmFixture(t)
			ctx := context.Background()
			r, e := f.service.Prepare(ctx, f.request(t, f.intent(t, evm.NativeTransfer, 0), "a"))
			checkError(t, e, nil)
			q := confirmationRequest(t, f, r, "confirm-a")
			target := r
			if alreadyConfirmed {
				out, e := confirmService(t, f, nil).Confirm(ctx, q)
				checkError(t, e, nil)
				target.Job = out.Job
			}
			aborter := abortService(t, f, nil)
			var c evm.PreparedRecord
			f.deps.Replay = &confirmReplayHook{base: f.deps.Replay, hook: func() {
				cancel := abortRequest(t, f, target, evm.AbortCancel, "between-cancel")
				_, e := aborter.Abort(ctx, cancel)
				checkError(t, e, nil)
				c, e = f.service.Prepare(ctx, f.request(t, r.Intent, "c"))
				checkError(t, e, nil)
			}}
			out, e := confirmService(t, f, nil).Confirm(ctx, q)
			checkError(t, e, core.ErrInvalidTransition)
			if out != (evm.ConfirmationOutcome{}) {
				t.Fatal("published stale confirmation")
			}
			checkError(t, f.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
				current, e := tx.Transactions().GetJob(tx.Context(), c.Job.Ref)
				if e == nil && current != c.Job {
					t.Fatal("old proof advanced C")
				}
				return e
			}), nil)
			want := 0
			if alreadyConfirmed {
				want = 1
			}
			assertConfirmationCount(t, f, want)
		})
	}
}
func TestConfirmPrepareIdempotencyNamespaceRemainsUnchanged(t *testing.T) {
	f := confirmFixture(t)
	ctx := context.Background()
	r, e := f.service.Prepare(ctx, f.request(t, f.intent(t, evm.NativeTransfer, 0), "same-key"))
	checkError(t, e, nil)
	q := confirmationRequest(t, f, r, "same-key")
	_, e = confirmService(t, f, nil).Confirm(ctx, q)
	checkError(t, e, core.ErrIdempotencyConflict)
	assertConfirmationCount(t, f, 0)
	q = confirmationRequest(t, f, r, "confirm-key")
	_, e = confirmService(t, f, nil).Confirm(ctx, q)
	checkError(t, e, nil)
	assertConfirmationCount(t, f, 1)
	// Same key with a newly signed different deadline is never another approval.
	q.Body.ValidUntil = q.Body.ValidUntil.Add(time.Nanosecond)
	q = signConfirmation(t, f, q)
	_, e = confirmService(t, f, nil).Confirm(ctx, q)
	if e == nil {
		t.Fatal("same idempotency key accepted changed Plan binding")
	}
	assertConfirmationCount(t, f, 1)
}
