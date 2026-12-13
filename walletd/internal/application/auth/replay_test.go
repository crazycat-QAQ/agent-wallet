//go:build linux || darwin

package auth

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/sqlite"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	authports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/auth"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func newReplayFixture(t *testing.T) (*authenticationFixture, *ReplayGuard) {
	t.Helper()
	f := newAuthenticationFixture(t)
	expect(t, f.store.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error {
		h, e := tx.Replay().GetOwnerHead(tx.Context(), testInstance)
		if e != nil {
			return e
		}
		if h.Sequence != 1 || h.CommandHash != f.genesis {
			t.Fatal("initialization lost chain genesis")
		}
		f.time = h.UpdatedAt.Add(time.Minute)
		return nil
	}), nil)
	g, e := NewReplayGuard(f.store, f.s.opts)
	expect(t, e, nil)
	g.now = func() time.Time { return f.time }
	return f, g
}

func replayInput(p identitymodel.PrincipalContext, id string) identitymodel.ReplayExecution {
	return identitymodel.ReplayExecution{OperationID: domaincore.OperationID(id), BodyType: p.BodyType(), BodyHash: p.BodyHash()}
}

func replayAgent(t *testing.T, f *authenticationFixture, m identitymodel.SignedAgentRequest) identitymodel.PrincipalContext {
	t.Helper()
	f.signAgent(t, &m, f.agent)
	p, e := f.s.VerifyAgentRequest(context.Background(), m)
	expect(t, e, nil)
	return p
}

func replayOwner(t *testing.T, f *authenticationFixture, m identitymodel.SignedOwnerCommand) identitymodel.PrincipalContext {
	t.Helper()
	h, e := f.s.codec.HashOwnerCommand(m.Message)
	expect(t, e, nil)
	m.Signature = identitymodel.MessageSignature(ed25519.Sign(f.owner, h[:]))
	p, e := f.s.VerifyOwnerCommand(context.Background(), m)
	expect(t, e, nil)
	return p
}

func replayEffectCount(count *int) authports.ReplayEffect {
	return func(context.Context, storageports.TxPorts, domaincore.OperationRef) ([]byte, error) {
		*count++
		return []byte(`{"accepted":true}`), nil
	}
}

func assertReplayError(t *testing.T, r identitymodel.ReplayResult, e, want error) {
	t.Helper()
	expect(t, e, want)
	if r.Operation.Ref.OperationID != "" || r.Operation.Result != nil || r.Replayed {
		t.Fatal("failure published provisional result")
	}
}

func TestReplayAgentRetriesSequencesAndRequestCommitment(t *testing.T) {
	f, g := newReplayFixture(t)
	ctx := context.Background()
	m := f.agentProof(t)
	p := replayAgent(t, f, m)
	var effects int
	effect := func(c context.Context, tx storageports.TxPorts, ref domaincore.OperationRef) ([]byte, error) {
		effects++
		w, e := tx.Wallets().Get(c, walletRef("a"))
		if e != nil {
			return nil, e
		}
		expected := w.Version
		w.Version++
		w.UpdatedAt = f.time
		w.State = domaincore.WalletMaterialStaged
		if e = tx.Wallets().CompareAndSet(c, expected, w); e != nil {
			return nil, e
		}
		return []byte(`{"accepted":true}`), nil
	}
	first, e := g.Execute(ctx, p, replayInput(p, "operation-a"), effect)
	expect(t, e, nil)
	if first.Replayed || first.Operation.State != domaincore.OperationSucceeded || first.Operation.Version != 3 || effects != 1 {
		t.Fatal("fresh execution was not committed exactly once")
	}
	first.Operation.Result[0] = 'X'
	retry, e := g.Execute(ctx, p, replayInput(p, "another-proposal"), effect)
	expect(t, e, nil)
	if !retry.Replayed || retry.Operation.Ref.OperationID != "operation-a" || string(retry.Operation.Result) != `{"accepted":true}` || effects != 1 {
		t.Fatal("exact retry did not return detached original result")
	}
	// New signed proof, same stable request/key: consume sequence 2, reuse result.
	m.Message.Replay.MessageID = "agent-next"
	m.Message.Replay.Sequence = 2
	p2 := replayAgent(t, f, m)
	r, e := g.Execute(ctx, p2, replayInput(p2, "unused-id"), effect)
	expect(t, e, nil)
	if !r.Replayed || effects != 1 {
		t.Fatal("renewed proof repeated effect")
	}
	// A conflicting body cannot consume sequence 3 or return the old result.
	m.Message.Replay.MessageID = "body-conflict"
	m.Message.Replay.Sequence = 3
	m.Message.Header.BodyHash[0] = 2
	bad := replayAgent(t, f, m)
	r, e = g.Execute(ctx, bad, replayInput(bad, "conflict-id"), effect)
	assertReplayError(t, r, e, domaincore.ErrIdempotencyConflict)
	m.Message.Replay.MessageID = "third"
	m.Message.Request.IdempotencyKey = "new-key"
	p3 := replayAgent(t, f, m)
	r, e = g.Execute(ctx, p3, replayInput(p3, "operation-b"), effect)
	expect(t, e, nil)
	if r.Replayed || effects != 2 {
		t.Fatal("conflict consumed sequence or new key did not execute")
	}
	// A consumed old proof can retrieve its result even after the head advances.
	r, e = g.Execute(ctx, p, replayInput(p, "unused-again"), effect)
	expect(t, e, nil)
	if !r.Replayed || effects != 2 {
		t.Fatal("old exact retry consumed another sequence")
	}
}

func TestReplaySessionIsolationAndDuplicates(t *testing.T) {
	for _, which := range []string{"same-sequence", "gap", "message-other-session", "changed-request", "changed-type", "new-session", "new-proof-same-session"} {
		t.Run(which, func(t *testing.T) {
			f, g := newReplayFixture(t)
			m := f.agentProof(t)
			p := replayAgent(t, f, m)
			var effects int
			_, e := g.Execute(context.Background(), p, replayInput(p, "first"), replayEffectCount(&effects))
			expect(t, e, nil)
			m.Message.Request.IdempotencyKey = "second-key"
			want := error(domaincore.ErrReplayDetected)
			switch which {
			case "same-sequence":
				m.Message.Replay.MessageID = "other-message"
			case "gap":
				m.Message.Replay.MessageID = "gap"
				m.Message.Replay.Sequence = 3
			case "message-other-session":
				m.Message.Replay.SessionID = "other-session"
			case "changed-request":
				m.Message.Request.RequestID = "different"
			case "changed-type":
				m.Message.Header.BodyType = "wallet.status.v1"
			case "new-session":
				m.Message.Replay.MessageID = "independent"
				m.Message.Replay.SessionID = "other-session"
				want = nil
			case "new-proof-same-session":
				m.Message.Replay.MessageID = "next"
				m.Message.Replay.Sequence = 2
				want = nil
			}
			next := replayAgent(t, f, m)
			r, e := g.Execute(context.Background(), next, replayInput(next, "next"), replayEffectCount(&effects))
			if want != nil {
				assertReplayError(t, r, e, want)
				if effects != 1 {
					t.Fatal("replay executed")
				}
			} else {
				expect(t, e, nil)
				if effects != 2 {
					t.Fatal("independent proof did not execute")
				}
			}
		})
	}
}

func TestReplayOwnerRecoverySharedChainAndRestart(t *testing.T) {
	f, g := newReplayFixture(t)
	ctx := context.Background()
	m := f.ownerProof(t)
	p := replayOwner(t, f, m)
	var effects int
	_, e := g.Execute(ctx, p, replayInput(p, "owner-op"), replayEffectCount(&effects))
	expect(t, e, nil)
	recovery := f.recoveryProof(t)
	recovery.Message.CommandSequence = 3
	recovery.Message.PreviousCommandHash = p.SigningHash()
	recovery.Message.MessageID = "recovery-third"
	h, e := f.s.codec.HashRecoveryCommand(recovery.Message)
	expect(t, e, nil)
	recovery.Signature = identitymodel.MessageSignature(ed25519.Sign(f.owner, h[:]))
	rp, e := f.s.VerifyRecoveryCommand(ctx, recovery)
	expect(t, e, nil)
	_, e = g.Execute(ctx, rp, replayInput(rp, "recovery-op"), replayEffectCount(&effects))
	expect(t, e, nil)
	// Initialized repositories cannot reset an advanced chain. The complete
	// initializer retry is also exercised by keyruntime integration tests.
	expect(t, f.store.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
		return tx.Replay().InitializeOwnerChain(tx.Context(), testInstance)
	}), domaincore.ErrInvalidTransition)

	expect(t, f.store.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
		head, e := tx.Replay().GetOwnerHead(tx.Context(), testInstance)
		if e != nil {
			return e
		}
		if head.Sequence != 3 || head.CommandHash != rp.SigningHash() || head.CommandHash == rp.ProofHash() || head.Version != 3 {
			t.Fatal("owner/recovery used a separate chain or wrong hash")
		}
		return nil
	}), nil)
	expect(t, f.store.Close(ctx), nil)
	f.store, e = sqlite.Open(ctx, f.options)
	expect(t, e, nil)
	t.Cleanup(func() { expect(t, f.store.Close(ctx), nil) })
	f.s.store = f.store
	g.store = f.store
	// Authenticate again after restart: same old proof only returns its result.
	p = replayOwner(t, f, m)
	r, e := g.Execute(ctx, p, replayInput(p, "restart-proposal"), replayEffectCount(&effects))
	expect(t, e, nil)
	if !r.Replayed || effects != 2 {
		t.Fatal("restart lost replay state")
	}
	for _, bad := range []string{"old", "gap", "bad-hash"} {
		next := m
		next.Message.MessageID = "bad-" + bad
		next.Message.CommandSequence = 4
		next.Message.PreviousCommandHash = rp.SigningHash()
		next.Message.Request.IdempotencyKey = "key-" + bad
		if bad == "old" {
			next.Message.CommandSequence = 2
		}
		if bad == "gap" {
			next.Message.CommandSequence = 5
		}
		if bad == "bad-hash" {
			next.Message.PreviousCommandHash = f.genesis
		}
		bp := replayOwner(t, f, next)
		r, e := g.Execute(ctx, bp, replayInput(bp, "bad-op-"+bad), replayEffectCount(&effects))
		assertReplayError(t, r, e, domaincore.ErrReplayDetected)
	}
	m.Message.MessageID = "fourth"
	m.Message.CommandSequence = 4
	m.Message.PreviousCommandHash = rp.SigningHash()
	m.Message.Request.IdempotencyKey = "fourth-key"
	p = replayOwner(t, f, m)
	_, e = g.Execute(ctx, p, replayInput(p, "fourth-op"), replayEffectCount(&effects))
	expect(t, e, nil)
	if effects != 3 {
		t.Fatal("persisted chain did not advance")
	}
}

func TestReplayPeerSessionIsIndependent(t *testing.T) {
	f, g := newReplayFixture(t)
	m := f.peerProof(t)
	p, e := f.s.VerifyPeerEnvelope(context.Background(), m)
	expect(t, e, nil)
	var effects int
	_, e = g.Execute(context.Background(), p, replayInput(p, "peer-op"), replayEffectCount(&effects))
	expect(t, e, nil)
	m.Message.Replay.Sequence = 2
	m.Message.Replay.MessageID = "peer-next"
	m.Message.Request.IdempotencyKey = "peer-second"
	f.signPeer(t, &m)
	p, e = f.s.VerifyPeerEnvelope(context.Background(), m)
	expect(t, e, nil)
	_, e = g.Execute(context.Background(), p, replayInput(p, "peer-next-op"), replayEffectCount(&effects))
	expect(t, e, nil)
	agent := replayAgent(t, f, f.agentProof(t))
	_, e = g.Execute(context.Background(), agent, replayInput(agent, "agent-op"), replayEffectCount(&effects))
	expect(t, e, nil)
	if effects != 3 {
		t.Fatal("peer and agent counters interfered")
	}
}

func TestReplayEffectFailureExpiryCancellationAndPanicRollback(t *testing.T) {
	for _, which := range []string{"error", "raw-error", "expired", "canceled", "panic", "empty-result"} {
		t.Run(which, func(t *testing.T) {
			f, g := newReplayFixture(t)
			p := replayOwner(t, f, f.ownerProof(t))
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			originalTime := f.time
			effect := func(c context.Context, tx storageports.TxPorts, _ domaincore.OperationRef) ([]byte, error) {
				w, e := tx.Wallets().Get(c, walletRef("a"))
				if e != nil {
					return nil, e
				}
				w.State = domaincore.WalletMaterialStaged
				w.Version++
				w.UpdatedAt = f.time
				if e = tx.Wallets().CompareAndSet(c, 1, w); e != nil {
					return nil, e
				}
				switch which {
				case "error":
					return nil, domaincore.ErrInvalidTransition
				case "raw-error":
					return nil, errors.New(errorCanary)
				case "expired":
					f.time = time.UnixMilli(int64(p.Expiry()))
				case "canceled":
					cancel()
				case "panic":
					panic("test panic")
				case "empty-result":
					return nil, nil
				}
				return []byte(`{"ok":true}`), nil
			}
			if which == "panic" {
				func() {
					defer func() {
						if recover() == nil {
							t.Fatal("panic swallowed")
						}
					}()
					_, _ = g.Execute(ctx, p, replayInput(p, "rollback-op"), effect)
				}()
			} else {
				r, e := g.Execute(ctx, p, replayInput(p, "rollback-op"), effect)
				want := error(domaincore.ErrInvalidTransition)
				switch which {
				case "raw-error":
					want = domaincore.ErrReplayUnavailable
				case "expired":
					want = domaincore.ErrAuthenticationExpired
				case "canceled":
					want = context.Canceled
				case "empty-result":
					want = domaincore.ErrInvalidArgument
				}
				assertReplayError(t, r, e, want)
			}
			f.time = originalTime
			expect(t, f.store.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error {
				c := tx.Context()
				w, e := tx.Wallets().Get(c, walletRef("a"))
				if e != nil {
					return e
				}
				if w.Version != 1 {
					t.Fatal("effect survived rollback")
				}
				h, e := tx.Replay().GetOwnerHead(c, testInstance)
				if e != nil {
					return e
				}
				if h.Sequence != 1 || h.CommandHash != f.genesis {
					t.Fatal("chain advanced on rollback")
				}
				_, e = tx.Operations().Get(c, domaincore.OperationRef{Scope: domaincore.OperationScope{InstanceID: testInstance}, OperationID: "rollback-op"})
				expect(t, e, domaincore.ErrNotFound)
				_, e = tx.Replay().Get(c, identitymodel.ReplayRef{Subject: identitymodel.ReplaySubject{InstanceID: testInstance, Kind: identitymodel.PrincipalOwner, PrincipalID: string(testInstance), CredentialVersion: 1}, MessageID: p.ReplayProof().MessageID})
				expect(t, e, domaincore.ErrNotFound)
				return nil
			}), nil)
			var count int
			_, e := g.Execute(context.Background(), p, replayInput(p, "rollback-op"), replayEffectCount(&count))
			expect(t, e, nil)
			if count != 1 {
				t.Fatal("rollback consumed proof or idempotency key")
			}
		})
	}
}

type replayUnknownStore struct {
	storageports.UnitOfWork
	committed bool
}

func (s replayUnknownStore) WithinTransaction(c context.Context, fn func(storageports.TxPorts) error) error {
	if !s.committed {
		return s.UnitOfWork.WithinTransaction(c, func(tx storageports.TxPorts) error {
			if e := fn(tx); e != nil {
				return e
			}
			return domaincore.ErrCommitUnknown
		})
	}
	if e := s.UnitOfWork.WithinTransaction(c, fn); e != nil {
		return e
	}
	return domaincore.ErrCommitUnknown
}

func TestReplayUnknownCommitReconcilesWithoutBlindExecution(t *testing.T) {
	for _, committed := range []bool{false, true} {
		t.Run(fmt.Sprint(committed), func(t *testing.T) {
			f, g := newReplayFixture(t)
			p := replayAgent(t, f, f.agentProof(t))
			var effects int
			g.store = replayUnknownStore{UnitOfWork: f.store, committed: committed}
			r, e := g.Execute(context.Background(), p, replayInput(p, "unknown-op"), replayEffectCount(&effects))
			assertReplayError(t, r, e, domaincore.ErrCommitUnknown)
			g.store = f.store
			r, e = g.Execute(context.Background(), p, replayInput(p, "retry-proposal"), replayEffectCount(&effects))
			expect(t, e, nil)
			if r.Replayed != committed {
				t.Fatal("unknown commit incorrectly classified")
			}
			want := 1
			if !committed {
				want = 2
			}
			if effects != want {
				t.Fatal("committed effect repeated")
			}
		})
	}
}

func TestReplayConcurrentProofExecutesAtMostOnce(t *testing.T) {
	f, g := newReplayFixture(t)
	p := replayAgent(t, f, f.agentProof(t))
	var effects atomic.Int32
	effect := func(context.Context, storageports.TxPorts, domaincore.OperationRef) ([]byte, error) {
		effects.Add(1)
		return []byte(`{"ok":true}`), nil
	}
	start := make(chan struct{})
	results := make(chan error, 16)
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, e := g.Execute(context.Background(), p, replayInput(p, "concurrent-op"), effect)
			results <- e
		}()
	}
	close(start)
	wg.Wait()
	close(results)
	for e := range results {
		if e != nil && !errors.Is(e, domaincore.ErrTransactionInUse) {
			t.Fatal(e)
		}
	}
	r, e := g.Execute(context.Background(), p, replayInput(p, "retry"), effect)
	expect(t, e, nil)
	if !r.Replayed || effects.Load() != 1 {
		t.Fatal("concurrent duplicate executed more than once")
	}
}

func TestReplayIdempotencyDoesNotCrossCredentialGenerations(t *testing.T) {
	f, g := newReplayFixture(t)
	m := f.agentProof(t)
	old := replayAgent(t, f, m)
	var effects int
	first, e := g.Execute(context.Background(), old, replayInput(old, "old-generation"), replayEffectCount(&effects))
	expect(t, e, nil)
	newKey := authenticationPrivate(t, 55)
	next := f.agentCredential.Clone()
	next.Ref.CredentialVersion = 2
	next.BindingVersion = 2
	next.Key = publicCredential(newKey)
	next.Status = identitymodel.CredentialCandidate
	expect(t, f.store.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error {
		c := tx.Context()
		if e := tx.Identity().CreateAgent(c, next); e != nil {
			return e
		}
		previous := f.agentCredential
		previous.Status = identitymodel.CredentialRevoked
		previous.Version++
		previous.UpdatedAt = previous.UpdatedAt.Add(time.Nanosecond)
		if e := tx.Identity().CompareAndSetAgent(c, 1, previous); e != nil {
			return e
		}
		next.Status = identitymodel.CredentialActive
		next.Version++
		next.UpdatedAt = next.UpdatedAt.Add(time.Nanosecond)
		return tx.Identity().CompareAndSetAgent(c, 1, next)
	}), nil)
	m.Message.Header.KeyID = next.Key.KeyID
	m.Message.Header.CredentialVersion = 2
	f.signAgent(t, &m, newKey)
	p, e := f.s.VerifyAgentRequest(context.Background(), m)
	expect(t, e, nil)
	second, e := g.Execute(context.Background(), p, replayInput(p, "new-generation"), replayEffectCount(&effects))
	expect(t, e, nil)
	if second.Replayed || second.Operation.Ref == first.Operation.Ref || effects != 2 {
		t.Fatal("new credential retrieved another generation's result")
	}
	r, e := g.Execute(context.Background(), old, replayInput(old, "old-retry"), replayEffectCount(&effects))
	assertReplayError(t, r, e, domaincore.ErrAuthenticationFailed)
}

// Exercise the persisted proof and idempotency record with both an exact retry
// and a second, authentically signed body reusing the same proof identifiers.
func FuzzReplayCommittedAgentBody(f *testing.F) {
	f.Add([]byte("R9"), []byte("R9"))
	f.Add([]byte("R9"), []byte("R9 changed"))
	f.Fuzz(func(t *testing.T, original, candidate []byte) {
		if len(original) > 4096 || len(candidate) > 4096 {
			return
		}
		fixture, guard := newReplayFixture(t)
		message := fixture.agentProof(t)
		message.Message.Header.BodyHash = sha256.Sum256(original)
		first := replayAgent(t, fixture, message)
		var effects int
		run := func(p identitymodel.PrincipalContext, id string) (identitymodel.ReplayResult, error) {
			return guard.Execute(t.Context(), p, replayInput(p, id), replayEffectCount(&effects))
		}
		result, err := run(first, "original")
		if err != nil || result.Replayed || effects != 1 {
			t.Fatal("original execution", err)
		}
		message.Message.Header.BodyHash = sha256.Sum256(candidate)
		result, err = run(replayAgent(t, fixture, message), "retry")
		if message.Message.Header.BodyHash != first.BodyHash() {
			assertReplayError(t, result, err, domaincore.ErrReplayDetected)
		} else if err != nil || !result.Replayed || result.Operation.Ref.OperationID != "original" {
			t.Fatal("exact retry lost original", err)
		}
		result, err = run(first, "again")
		if err != nil || !result.Replayed || result.Operation.Ref.OperationID != "original" || effects != 1 {
			t.Fatal("original proof or effect count changed", effects, err)
		}
	})
}

// Simulate the same 82 ms backward clock adjustment observed between a
// successful pairing approval and the next certificate command.
func TestOwnerReplayAcrossWallClockCorrection(t *testing.T) {
	for _, expires := range []bool{false, true} {
		name := "valid"
		if expires {
			name = "expires-while-waiting"
		}
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			f, g := newReplayFixture(t)
			first := replayOwner(t, f, f.ownerProof(t))
			effects := 0
			_, err := g.Execute(ctx, first, replayInput(first, "approval"), replayEffectCount(&effects))
			expect(t, err, nil)
			prior := f.time
			f.time = prior.Add(-82 * time.Millisecond)
			second := f.ownerProof(t)
			second.Message.CommandSequence = 3
			second.Message.IssuedAt = identitymodel.MessageTime(prior.Add(-30 * time.Second).UnixMilli())
			second.Message.PreviousCommandHash = first.SigningHash()
			second.Message.MessageID = "cert-message"
			second.Message.Request = identitymodel.RequestBinding{RequestID: "certificate", IdempotencyKey: "cert-key"}
			if expires {
				second.Message.Expiry = identitymodel.MessageTime(prior.Add(-time.Millisecond).UnixMilli())
			}
			p := replayOwner(t, f, second)
			input := replayInput(p, "certificate")
			// The clock cannot catch up within this request budget.
			g.now = func() time.Time { return prior.Add(-20 * time.Second) }
			short, cancel := context.WithTimeout(ctx, 5*time.Second)
			got, err := g.Execute(short, p, input, replayEffectCount(&effects))
			cancel()
			assertReplayError(t, got, err, domaincore.ErrAuthenticationUnavailable)
			checkHead := func(seq uint64, hash identitymodel.MessageDigest) {
				t.Helper()
				expect(t, f.store.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
					head, e := tx.Replay().GetOwnerHead(tx.Context(), testInstance)
					if e != nil {
						return e
					}
					if head.Sequence != seq || head.CommandHash != hash || head.UpdatedAt.Before(prior) {
						t.Fatal("incorrect Owner chain after clock correction", head)
					}
					return nil
				}), nil)
			}
			checkHead(2, first.SigningHash())
			start := time.Now()
			g.now = func() time.Time { return f.time.Add(time.Since(start)) }
			got, err = g.Execute(ctx, p, input, replayEffectCount(&effects))
			if expires {
				assertReplayError(t, got, err, domaincore.ErrAuthenticationExpired)
				checkHead(2, first.SigningHash())
				if effects != 1 {
					t.Fatal("expired command applied", effects)
				}
				return
			}
			expect(t, err, nil)
			if got.Replayed || got.Operation.CreatedAt.Before(prior) {
				t.Fatal("invalid first commit time")
			}
			retry, err := g.Execute(ctx, p, input, replayEffectCount(&effects))
			expect(t, err, nil)
			if !retry.Replayed || effects != 2 || retry.Operation.Ref != got.Operation.Ref {
				t.Fatal("expected one certificate operation")
			}
			checkHead(3, p.SigningHash())
		})
	}
}
