//go:build linux || darwin

package sqlite

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	signatures "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/identity"
	appauth "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/auth"
	app "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/transaction"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	signingmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/signing"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"sync"
	"testing"
	"time"
)

func abortService(t *testing.T, f *prepareFixture, now *time.Time) *app.EVMAborter {
	t.Helper()
	sig, e := signatures.New(f.codec)
	checkError(t, e, nil)
	a, e := appauth.NewAuthenticators(f.s, f.codec, sig, appauth.AuthenticationOptions{InstanceID: f.source.Ref.Wallet.InstanceID, NodeRole: core.RoleLocal})
	checkError(t, e, nil)
	c, e := canonical.NewEVMAbortCodec()
	checkError(t, e, nil)
	clock := f.deps.Now
	if now != nil {
		clock = func() time.Time { return *now }
	}
	service, e := app.NewEVMAborter(app.EVMAbortDependencies{Store: f.s, Agent: a, Owner: a, Authorize: f.deps.Authorize, Replay: f.deps.Replay, Codec: c, Now: clock})
	checkError(t, e, nil)
	return service
}
func abortRequest(t *testing.T, f *prepareFixture, r evm.PreparedRecord, reason evm.AbortReason, idem string) evm.AbortRequest {
	t.Helper()
	b := evm.AbortBody{Ref: r.Job.Ref, PlanHash: r.Job.Plan.Hash, Generation: r.NonceGeneration, JobVersion: r.Job.Version, Reason: reason}
	c, e := canonical.NewEVMAbortCodec()
	checkError(t, e, nil)
	hash, e := c.HashAbort(b)
	checkError(t, e, nil)
	q := f.request(t, r.Intent, idem)
	f.sequence--
	p := q.Proof
	p.Message.Header.BodyType = evm.CancelBodyType
	p.Message.Header.BodyHash = hash
	p.Message.Replay.SessionID = "abort-" + idem
	p.Message.Replay.MessageID = "abort-message-" + idem
	p.Message.Replay.Sequence = 1
	h, e := f.codec.HashAgentRequest(p.Message)
	checkError(t, e, nil)
	p.Signature = identity.MessageSignature(ed25519.Sign(f.private, h[:]))
	return evm.AbortRequest{Body: b, Agent: &p}
}
func TestAbortReuses7Preserves8AndFencesOldProofs(t *testing.T) {
	f := newPrepareFixtureWithScopes(t, []string{"transaction.cancel", "transaction.prepare"})
	ctx := context.Background()
	q := f.request(t, f.intent(t, evm.NativeTransfer, 0), "a7")
	a, e := f.service.Prepare(ctx, q)
	checkError(t, e, nil)
	b, e := f.service.Prepare(ctx, f.request(t, a.Intent, "b8"))
	checkError(t, e, nil)
	service := abortService(t, f, nil)
	cancel := abortRequest(t, f, a, evm.AbortCancel, "cancel-a")
	receipt, e := service.Abort(ctx, cancel)
	checkError(t, e, nil)
	c, e := f.service.Prepare(ctx, f.request(t, a.Intent, "c7"))
	checkError(t, e, nil)
	n, _ := c.Plan.Parameters().Nonce.Uint64()
	if n != 7 || c.NonceGeneration != 2 {
		t.Fatal("C did not reuse 7 generation 2")
	}
	for _, retry := range []evm.AbortRequest{cancel, abortRequest(t, f, a, evm.AbortCancel, "new-cancel-a")} {
		again, e := service.Abort(ctx, retry)
		checkError(t, e, nil)
		if again != receipt {
			t.Fatal("repeat release changed checkpoint")
		}
	}
	_, e = f.service.Prepare(ctx, q)
	checkError(t, e, core.ErrInvalidTransition)
	checkError(t, f.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		current, e := tx.Transactions().GetJob(tx.Context(), a.Job.Ref)
		if e != nil {
			return e
		}
		if current.State != model.Cancelled || current.PlanState != model.PlanInvalidated {
			t.Fatal("old job actionable")
		}
		next := a.Job
		next.State = model.AgentConfirmed
		next.PlanState = model.PlanConfirmed
		next.ConfirmationProofHash = [32]byte{1}
		next.Version++
		next.UpdatedAt = time.Now().UTC()
		if e = tx.Transactions().CompareAndSet(tx.Context(), a.Job.Expected(), next, model.Progress); e == nil {
			t.Fatal("late confirmation accepted")
		}
		lease, e := tx.Nonces().Get(tx.Context(), evm.NonceLeaseRef{Wallet: c.Job.Ref.Wallet, RequestID: c.Job.Ref.RequestID})
		if e != nil {
			return e
		}
		slot, e := tx.Nonces().Slot(tx.Context(), lease.Account, lease.Nonce)
		if e != nil {
			return e
		}
		if slot.Lease != lease.Ref || slot.Generation != 2 || slot.State != evm.NonceReserved {
			t.Fatal("repeat cancelled C")
		}
		unchanged, e := tx.Transactions().GetJob(tx.Context(), b.Job.Ref)
		if e != nil {
			return e
		}
		if unchanged != b.Job {
			t.Fatal("B changed")
		}
		return nil
	}), nil)
	var events int
	checkError(t, f.s.db.QueryRow("SELECT count(*) FROM transaction_abort_events").Scan(&events), nil)
	if events != 1 {
		t.Fatal("duplicate abort event")
	}
}
func TestAbortExpiryUsesIndependentPersistedDeadline(t *testing.T) {
	f := newPrepareFixtureWithScopes(t, []string{"transaction.cancel", "transaction.prepare"})
	ctx := context.Background()
	f.deps.Lifetime = time.Second
	var e error
	f.service, e = app.NewEVMPreparer(f.deps)
	checkError(t, e, nil)
	q := f.request(t, f.intent(t, evm.NativeTransfer, 0), "expiring")
	r, e := f.service.Prepare(ctx, q)
	checkError(t, e, nil)
	if r.ValidUntil.IsZero() || r.ValidUntil.UnixMilli() == int64(q.Proof.Message.Replay.Expiry) {
		t.Fatal("business deadline not independent")
	}
	now := r.Job.UpdatedAt
	service := abortService(t, f, &now)
	abort := abortRequest(t, f, r, evm.AbortExpire, "expire-a")
	_, e = service.Abort(ctx, abort)
	checkError(t, e, core.ErrInvalidTransition)
	now = r.ValidUntil
	next := r.Job
	next.State = model.AgentConfirmed
	next.PlanState = model.PlanConfirmed
	next.ConfirmationProofHash = [32]byte{2}
	next.Version++
	next.UpdatedAt = now
	e = f.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		return tx.Transactions().CompareAndSet(tx.Context(), r.Job.Expected(), next, model.Progress)
	})
	checkError(t, e, core.ErrInvalidTransition)
	_, e = service.Abort(ctx, abort)
	checkError(t, e, nil)
	var current model.Job
	checkError(t, f.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		var e error
		current, e = tx.Transactions().GetJob(tx.Context(), r.Job.Ref)
		return e
	}), nil)
	if current.State != model.Expired {
		t.Fatal("not expired")
	}
	_, e = f.service.Prepare(ctx, q)
	checkError(t, e, core.ErrInvalidTransition)
}
func TestAbortEveryWriteFailureRollsBackAndSameProofRetries(t *testing.T) {
	for _, table := range []string{"transaction_jobs_v2", "nonce_release_checkpoints", "transaction_abort_events", "nonce_slots", "nonce_accounts_v2"} {
		t.Run(table, func(t *testing.T) {
			f := newPrepareFixtureWithScopes(t, []string{"transaction.cancel", "transaction.prepare"})
			ctx := context.Background()
			r, e := f.service.Prepare(ctx, f.request(t, f.intent(t, evm.NativeTransfer, 0), "rollback"))
			checkError(t, e, nil)
			q := abortRequest(t, f, r, evm.AbortCancel, "rollback-cancel")
			service := abortService(t, f, nil)
			verb := "UPDATE"
			if table == "nonce_release_checkpoints" || table == "transaction_abort_events" {
				verb = "INSERT"
			}
			_, e = f.s.db.Exec("CREATE TRIGGER fail_abort BEFORE " + verb + " ON " + table + " BEGIN SELECT RAISE(ABORT,'injected'); END")
			checkError(t, e, nil)
			out, e := service.Abort(ctx, q)
			if e == nil || out != (evm.NonceReleaseCheckpoint{}) {
				t.Fatal("false release success")
			}
			for _, name := range []string{"nonce_release_checkpoints", "transaction_abort_events"} {
				var n int
				checkError(t, f.s.db.QueryRow("SELECT count(*) FROM "+name).Scan(&n), nil)
				if n != 0 {
					t.Fatal("partial release")
				}
			}
			var current model.Job
			checkError(t, f.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
				var e error
				current, e = tx.Transactions().GetJob(tx.Context(), r.Job.Ref)
				return e
			}), nil)
			if current != r.Job {
				t.Fatal("partial job mutation")
			}
			_, e = f.s.db.Exec("DROP TRIGGER fail_abort")
			checkError(t, e, nil)
			_, e = service.Abort(ctx, q)
			checkError(t, e, nil)
		})
	}
}
func TestAbortRejectsTamperingWrongAgentAndSigningAttempt(t *testing.T) {
	qf := newQuotaFixture(t)
	qf.h.activate(t, qf.h.fields)
	f := qf.h.f
	ctx := context.Background()
	r, e := f.service.Prepare(ctx, f.request(t, f.intent(t, evm.NativeTransfer, 0), "signed"))
	checkError(t, e, nil)
	service := abortService(t, f, nil)
	q := abortRequest(t, f, r, evm.AbortCancel, "tamper")
	q.Body.Generation++
	_, e = service.Abort(ctx, q)
	checkError(t, e, core.ErrAuthenticationFailed)
	q = abortRequest(t, f, r, evm.AbortCancel, "bad-signature")
	q.Agent.Signature[0] ^= 1
	_, e = service.Abort(ctx, q)
	if e == nil {
		t.Fatal("bad signature accepted")
	}
	_, e = confirmService(t, f, nil).Confirm(ctx, confirmationRequest(t, f, r, "confirm-attempt"))
	checkError(t, e, nil)
	_, e = qf.service.Reserve(ctx, qf.lease, r.Job.Ref)
	checkError(t, e, nil)
	state, e := qf.service.Resolve(ctx, signingmodel.SigningReference{Wallet: r.Job.Ref.Wallet, RequestID: r.Job.Ref.RequestID})
	checkError(t, e, nil)
	gate, e := qf.service.LocalHDGate(qf.lease)
	checkError(t, e, nil)
	_, e = gate.Commit(ctx, state, "attempt")
	checkError(t, e, nil)
	r.Job.Version = 4
	q = abortRequest(t, f, r, evm.AbortCancel, "after-attempt")
	_, e = qf.service.Abort(ctx, qf.lease, service, q)
	checkError(t, e, core.ErrInvalidTransition)
	var n int
	checkError(t, f.s.db.QueryRow("SELECT count(*) FROM nonce_release_checkpoints").Scan(&n), nil)
	if n != 0 {
		t.Fatal("attempt released")
	}
}
func TestAbortRestartAndMissingEvidenceFailClosed(t *testing.T) {
	f := newPrepareFixtureWithScopes(t, []string{"transaction.cancel", "transaction.prepare"})
	ctx := context.Background()
	r, e := f.service.Prepare(ctx, f.request(t, f.intent(t, evm.NativeTransfer, 0), "restart"))
	checkError(t, e, nil)
	q := abortRequest(t, f, r, evm.AbortCancel, "restart-cancel")
	service := abortService(t, f, nil)
	out, e := service.Abort(ctx, q)
	checkError(t, e, nil)
	checkError(t, f.s.Close(ctx), nil)
	f.s = openStore(t, f.opts)
	opts := appauth.AuthenticationOptions{InstanceID: f.source.Ref.Wallet.InstanceID, NodeRole: core.RoleLocal}
	sig, e := signatures.New(f.codec)
	checkError(t, e, nil)
	f.deps.Authenticate, e = appauth.NewAuthenticators(f.s, f.codec, sig, opts)
	checkError(t, e, nil)
	f.deps.Authorize, e = appauth.NewAPIAuthorizer(f.s, opts)
	checkError(t, e, nil)
	f.deps.Replay, e = appauth.NewReplayGuard(f.s, opts)
	checkError(t, e, nil)
	service = abortService(t, f, nil)
	again, e := service.Abort(ctx, q)
	checkError(t, e, nil)
	if again != out {
		t.Fatal("restart changed receipt")
	}
	_, e = f.s.db.Exec("DELETE FROM transaction_abort_events")
	checkError(t, e, nil)
	e = f.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		_, e := tx.Transactions().GetPrepared(tx.Context(), r.Job.Ref)
		return e
	})
	checkError(t, e, core.ErrStorageFailure)
}

// Public genesis fixtures model a completed initialization; no private runtime
// or transaction signing key is introduced for Owner cancellation.
func seedAbortOwner(t *testing.T, f *prepareFixture) ed25519.PrivateKey {
	t.Helper()
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{85}, 32))
	t.Cleanup(func() { clear(key) })
	public := identity.IdentityPublicKey(key[32:])
	owner := identity.OwnerCredential{Ref: identity.OwnerCredentialRef{InstanceID: f.source.Ref.Wallet.InstanceID, CredentialVersion: 1}, Key: identity.CredentialKey{PublicKey: public, KeyID: identity.IdentityKeyID(public)}, Status: identity.CredentialActive, RecordVersion: repoVersion()}
	checkError(t, f.s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error { return tx.Identity().CreateOwner(tx.Context(), owner) }), nil)
	op := operationFixture()
	op["kind"] = "INSTANCE_INIT"
	op["state"] = "SUCCEEDED"
	op["result"] = []byte("{}")
	checkError(t, insertFixture(f.s.db, "operation_records", op), nil)
	binding, initial := identityFixtures()
	at := initial.CreatedAt.UTC().Format(businessTimeLayout)
	checkError(t, insertFixture(f.s.db, "instance_init_bindings", map[string]any{"instance_id": owner.Ref.InstanceID, "operation_id": binding.Intent.OperationID, "owner_public_key": public[:], "body_hash": binding.BodyHash[:], "created_at": at}), nil)
	checkError(t, insertFixture(f.s.db, "instance_initial_identities", map[string]any{"instance_id": owner.Ref.InstanceID, "operation_id": initial.OperationID, "device_public_key": initial.DevicePublicKey[:], "device_key_id": initial.DeviceKeyID[:], "audit_public_key": initial.AuditPublicKey[:], "audit_key_id": initial.AuditKeyID[:], "owner_command_hash": initial.OwnerCommandHash[:], "created_at": at}), nil)
	checkError(t, insertFixture(f.s.db, "command_chain_heads", map[string]any{"instance_id": owner.Ref.InstanceID, "credential_version": 1, "command_sequence": 1, "command_hash": initial.OwnerCommandHash[:], "state_version": 1, "created_at": at, "updated_at": at}), nil)
	return key
}
func TestAbortOwnerNarrowActionAndAgentRevocation(t *testing.T) {
	f := newPrepareFixtureWithScopes(t, []string{"transaction.cancel", "transaction.prepare"})
	ctx := context.Background()
	r, e := f.service.Prepare(ctx, f.request(t, f.intent(t, evm.NativeTransfer, 0), "owner-target"))
	checkError(t, e, nil)
	key := seedAbortOwner(t, f)
	q := abortRequest(t, f, r, evm.AbortCancel, "agent-revoked")
	service := abortService(t, f, nil)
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
	_, e = service.Abort(ctx, q)
	if e == nil {
		t.Fatal("revoked agent cancelled")
	}
	c, e := canonical.NewEVMAbortCodec()
	checkError(t, e, nil)
	hash, e := c.HashAbort(q.Body)
	checkError(t, e, nil)
	now := time.Now().UTC()
	_, initial := identityFixtures()
	owner := identity.SignedOwnerCommand{Message: identity.OwnerCommand{Header: identity.MessageHeader{APIVersion: 1, Domain: identity.DomainOwnerCommand, Environment: r.Job.Ref.Environment, Resource: q.Agent.Message.Header.Resource, Algorithm: identity.AlgorithmEd25519, KeyID: identity.IdentityKeyID(identity.IdentityPublicKey(key[32:])), CredentialVersion: 1, BodyType: evm.OwnerAbortBodyType, BodyHash: hash}, MessageID: "owner-abort-message", Request: identity.RequestBinding{RequestID: "owner-abort-client", IdempotencyKey: "owner-abort-idem"}, CommandSequence: 2, PreviousCommandHash: initial.OwnerCommandHash, IssuedAt: identity.MessageTime(now.Add(-time.Second).UnixMilli()), Expiry: identity.MessageTime(now.Add(time.Minute).UnixMilli())}}
	h, e := f.codec.HashOwnerCommand(owner.Message)
	checkError(t, e, nil)
	owner.Signature = identity.MessageSignature(ed25519.Sign(key, h[:]))
	result, e := service.Abort(ctx, evm.AbortRequest{Body: q.Body, Owner: &owner})
	checkError(t, e, nil)
	again, e := service.Abort(ctx, evm.AbortRequest{Body: q.Body, Owner: &owner})
	checkError(t, e, nil)
	if result != again {
		t.Fatal("owner replay changed result")
	}
	rule, ok := identity.ActionTransactionAbort.Permission()
	if !ok || rule.Principal != identity.PrincipalOwner || rule.Domain != identity.DomainOwnerCommand || rule.Policy || !rule.Local || rule.WalletMode != core.WalletLocalHD {
		t.Fatal("owner scope broadened")
	}
	principal, e := f.deps.Authenticate.(interface {
		VerifyOwnerCommand(context.Context, identity.SignedOwnerCommand) (identity.PrincipalContext, error)
	}).VerifyOwnerCommand(ctx, owner)
	checkError(t, e, nil)
	checkError(t, f.deps.Authorize.Authorize(ctx, principal, identity.ActionTransactionPrepare, owner.Message.Header.Resource), core.ErrAuthorizationDenied)
}
func TestAbortDifferentAgentCannotCancelOthersJob(t *testing.T) {
	f := newPrepareFixtureWithScopes(t, []string{"transaction.cancel", "transaction.prepare"})
	ctx := context.Background()
	r, e := f.service.Prepare(ctx, f.request(t, f.intent(t, evm.NativeTransfer, 0), "owned-a"))
	checkError(t, e, nil)
	other := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{86}, 32))
	defer clear(other)
	a := f.agent
	a.Ref.AgentID = "other-agent"
	a.BindingVersion = 2
	a.Key.PublicKey = identity.IdentityPublicKey(other[32:])
	a.Key.KeyID = identity.IdentityKeyID(a.Key.PublicKey)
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
		return tx.Identity().CreateAgent(tx.Context(), a)
	}), nil)
	q := abortRequest(t, f, r, evm.AbortCancel, "other-cancel")
	q.Agent.Message.AgentID = a.Ref.AgentID
	q.Agent.Message.Header.KeyID = a.Key.KeyID
	h, e := f.codec.HashAgentRequest(q.Agent.Message)
	checkError(t, e, nil)
	q.Agent.Signature = identity.MessageSignature(ed25519.Sign(other, h[:]))
	_, e = abortService(t, f, nil).Abort(ctx, q)
	checkError(t, e, core.ErrScopeMismatch)
}
func TestAbortConcurrentDuplicateAndConfirmationAreExclusive(t *testing.T) {
	for round := range 6 {
		t.Run(fmt.Sprint(round), func(t *testing.T) {
			f := newPrepareFixtureWithScopes(t, []string{"transaction.cancel", "transaction.prepare"})
			ctx := storage.PeerAdmission(t.Context())
			r, e := f.service.Prepare(ctx, f.request(t, f.intent(t, evm.NativeTransfer, 0), "race"))
			checkError(t, e, nil)
			q := abortRequest(t, f, r, evm.AbortCancel, "race-cancel")
			service := abortService(t, f, nil)
			next := r.Job
			next.State = model.AgentConfirmed
			next.PlanState = model.PlanConfirmed
			next.ConfirmationProofHash = [32]byte{1}
			next.Version++
			next.UpdatedAt = time.Now().UTC()
			start := make(chan struct{})
			var wg sync.WaitGroup
			errs := make([]error, 2)
			for i := range 2 {
				wg.Add(1)
				go func(i int) {
					defer wg.Done()
					<-start
					for try := 0; try < 1000; try++ {
						if i == 0 {
							_, errs[i] = service.Abort(ctx, q)
						} else {
							errs[i] = f.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
								return tx.Transactions().CompareAndSet(tx.Context(), r.Job.Expected(), next, model.Progress)
							})
						}
						if !errors.Is(errs[i], core.ErrTransactionInUse) {
							return
						}
						time.Sleep(time.Millisecond)
					}
				}(i)
			}
			close(start)
			wg.Wait()
			if (errs[0] == nil) == (errs[1] == nil) {
				t.Fatalf("expected one CAS winner: %v", errs)
			}
			checkError(t, f.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
				current, err := tx.Transactions().GetJob(tx.Context(), r.Job.Ref)
				if err != nil {
					return err
				}
				want := model.AgentConfirmed
				if errs[0] == nil {
					want = model.Cancelled
				}
				if current.State != want || current.Version != next.Version {
					t.Fatalf("persisted winner: state=%s version=%d, expected %s version=%d", current.State, current.Version, want, next.Version)
				}
				return nil
			}), nil)
			if errs[0] == nil {
				again, e := service.Abort(ctx, q)
				checkError(t, e, nil)
				if again.JobVersion != 3 {
					t.Fatal("duplicate advanced version")
				}
			}
		})
	}
}
func TestPrepareRetryAfterDeadlineDoesNotAllocateOrReturnOldPlan(t *testing.T) {
	f := newPrepareFixture(t)
	ctx := context.Background()
	q := f.request(t, f.intent(t, evm.NativeTransfer, 0), "past-deadline")
	r, e := f.service.Prepare(ctx, q)
	checkError(t, e, nil)
	future := r.ValidUntil
	f.deps.Now = func() time.Time { return future }
	service, e := app.NewEVMPreparer(f.deps)
	checkError(t, e, nil)
	calls := f.rpc.calls
	out, e := service.Prepare(ctx, q)
	checkError(t, e, core.ErrInvalidTransition)
	if out.Job.Ref.RequestID != "" || f.rpc.calls != calls {
		t.Fatal("expired retry returned a plan or queried RPC")
	}
	countPrepared(t, f.s, 1)
}

func TestAbortConcurrentPrepareNeverSharesCurrentGeneration(t *testing.T) {
	for round := range 4 {
		t.Run(fmt.Sprint(round), func(t *testing.T) {
			f := newPrepareFixtureWithScopes(t, []string{"transaction.cancel", "transaction.prepare"})
			ctx := context.Background()
			a, e := f.service.Prepare(ctx, f.request(t, f.intent(t, evm.NativeTransfer, 0), "a"))
			checkError(t, e, nil)
			b, e := f.service.Prepare(ctx, f.request(t, a.Intent, "b"))
			checkError(t, e, nil)
			cancel := abortRequest(t, f, a, evm.AbortCancel, "cancel-a")
			create := f.request(t, a.Intent, "c")
			service := abortService(t, f, nil)
			start := make(chan struct{})
			var wg sync.WaitGroup
			var c evm.PreparedRecord
			errs := make([]error, 2)
			for i := range 2 {
				wg.Add(1)
				go func(i int) {
					defer wg.Done()
					<-start
					for attempt := 0; attempt < 1000; attempt++ {
						if i == 0 {
							_, errs[i] = service.Abort(ctx, cancel)
						} else {
							c, errs[i] = f.service.Prepare(ctx, create)
						}
						if !errors.Is(errs[i], core.ErrTransactionInUse) && !errors.Is(errs[i], core.ErrVersionConflict) && !errors.Is(errs[i], core.ErrAuthenticationUnavailable) && !errors.Is(errs[i], core.ErrAuthorizationUnavailable) && !errors.Is(errs[i], core.ErrReplayUnavailable) {
							return
						}
						time.Sleep(time.Duration(1+(attempt*7+i*11)%19) * time.Millisecond)
					}
				}(i)
			}
			close(start)
			wg.Wait()
			for _, e := range errs {
				checkError(t, e, nil)
			}
			n, _ := c.Plan.Parameters().Nonce.Uint64()
			if n != 7 && n != 9 {
				t.Fatal("unsafe raced selection", n)
			}
			if n == 9 {
				d, e := f.service.Prepare(ctx, f.request(t, a.Intent, "d"))
				checkError(t, e, nil)
				dn, _ := d.Plan.Parameters().Nonce.Uint64()
				if dn != 7 || d.NonceGeneration != 2 {
					t.Fatal("released hole lost")
				}
			} else if c.NonceGeneration != 2 {
				t.Fatal("reused generation unchanged")
			}
			checkError(t, f.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
				j, e := tx.Transactions().GetJob(tx.Context(), b.Job.Ref)
				if e != nil {
					return e
				}
				if j != b.Job {
					t.Fatal("B changed")
				}
				old, e := tx.Transactions().GetJob(tx.Context(), a.Job.Ref)
				if e != nil {
					return e
				}
				if old.State != model.Cancelled {
					t.Fatal("A not aborted")
				}
				return nil
			}), nil)
		})
	}
}
func TestAbortConfirmedWithoutAttemptAndStorageEvidenceDamage(t *testing.T) {
	for _, damage := range []string{"none", "deadline", "proof", "table"} {
		t.Run(damage, func(t *testing.T) {
			f := newPrepareFixtureWithScopes(t, []string{"transaction.cancel", "transaction.prepare"})
			ctx := context.Background()
			r, e := f.service.Prepare(ctx, f.request(t, f.intent(t, evm.NativeTransfer, 0), "confirmed"))
			checkError(t, e, nil)
			confirmed := r.Job
			confirmed.State = model.AgentConfirmed
			confirmed.PlanState = model.PlanConfirmed
			confirmed.ConfirmationProofHash = [32]byte{1}
			confirmed.Version++
			confirmed.UpdatedAt = time.Now().UTC()
			checkError(t, f.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
				return tx.Transactions().CompareAndSet(tx.Context(), r.Job.Expected(), confirmed, model.Progress)
			}), nil)
			r.Job = confirmed
			q := abortRequest(t, f, r, evm.AbortCancel, "confirmed-cancel")
			service := abortService(t, f, nil)
			_, e = service.Abort(ctx, q)
			checkError(t, e, nil)
			switch damage {
			case "deadline":
				_, e = f.s.db.Exec("DELETE FROM transaction_validities")
			case "proof":
				_, e = f.s.db.Exec("UPDATE transaction_abort_events SET proof=x'00'")
			case "table":
				_, e = f.s.db.Exec("ALTER TABLE transaction_validities RENAME TO hidden_validity")
			}
			checkError(t, e, nil)
			_, e = service.Abort(ctx, q)
			if damage == "none" {
				checkError(t, e, nil)
			} else {
				checkError(t, e, core.ErrStorageFailure)
			}
		})
	}
}

func TestAbortCommitUnknownAndCallbackFaults(t *testing.T) {
	for _, mode := range []string{"commit", "rollback", "panic", "error"} {
		t.Run(mode, func(t *testing.T) {
			f := newPrepareFixtureWithScopes(t, []string{"transaction.cancel", "transaction.prepare"})
			ctx := context.Background()
			r, e := f.service.Prepare(ctx, f.request(t, f.intent(t, evm.NativeTransfer, 0), "fault-a"))
			checkError(t, e, nil)
			wrapper := &prepareReplayFault{base: f.deps.Replay, store: f.s, mode: mode, armed: true}
			f.deps.Replay = wrapper
			service := abortService(t, f, nil)
			q := abortRequest(t, f, r, evm.AbortCancel, "fault-abort")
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
				out, e := service.Abort(ctx, q)
				if out != (evm.NonceReleaseCheckpoint{}) {
					t.Fatal("uncertain abort published success")
				}
				if mode == "commit" || mode == "rollback" {
					checkError(t, e, core.ErrCommitUnknown)
				} else {
					checkError(t, e, core.ErrInvalidArgument)
				}
			}()
			if panicked != (mode == "panic") {
				t.Fatal("panic was swallowed")
			}
			var checkpoints int
			checkError(t, f.s.db.QueryRow("SELECT count(*) FROM nonce_release_checkpoints").Scan(&checkpoints), nil)
			want := 0
			if mode == "commit" {
				want = 1
			}
			if checkpoints != want {
				t.Fatal("partial or missing abort")
			}
			receipt, e := service.Abort(ctx, q)
			checkError(t, e, nil)
			if receipt.JobVersion != 3 || receipt.Generation != 1 {
				t.Fatal("retry changed generation")
			}
			c, e := f.service.Prepare(ctx, f.request(t, r.Intent, "after-fault"))
			checkError(t, e, nil)
			n, _ := c.Plan.Parameters().Nonce.Uint64()
			if n != 7 || c.NonceGeneration != 2 {
				t.Fatal("fault lost released slot")
			}
		})
	}
}
func TestAbortWriteFailurePoisonsEvenIgnoredRepositoryError(t *testing.T) {
	f := newPrepareFixtureWithScopes(t, []string{"transaction.cancel", "transaction.prepare"})
	ctx := context.Background()
	r, e := f.service.Prepare(ctx, f.request(t, f.intent(t, evm.NativeTransfer, 0), "ignored-error"))
	checkError(t, e, nil)
	q := abortRequest(t, f, r, evm.AbortCancel, "ignored-cancel")
	p, e := f.deps.Authenticate.VerifyAgentRequest(ctx, *q.Agent)
	checkError(t, e, nil)
	checkError(t, f.deps.Authorize.Authorize(ctx, p, identity.ActionTransactionCancel, q.Agent.Message.Header.Resource), nil)
	_, e = f.s.db.Exec("CREATE TRIGGER fail_abort BEFORE UPDATE ON nonce_slots BEGIN SELECT RAISE(ABORT,'injected'); END")
	checkError(t, e, nil)
	_, e = f.deps.Replay.Execute(ctx, p, identity.ReplayExecution{OperationID: "ignore-abort-error", BodyType: evm.CancelBodyType, BodyHash: q.Agent.Message.Header.BodyHash}, func(c context.Context, tx storage.TxPorts, op core.OperationRef) ([]byte, error) {
		_, err := tx.Transactions().Abort(c, q, op, time.Now().UTC())
		if err == nil {
			t.Fatal("failure not injected")
		}
		return []byte("{}"), nil
	})
	checkError(t, e, core.ErrStorageFailure)
	var count int
	checkError(t, f.s.db.QueryRow("SELECT count(*) FROM nonce_release_checkpoints").Scan(&count), nil)
	if count != 0 {
		t.Fatal("ignored error committed partial release")
	}
}
