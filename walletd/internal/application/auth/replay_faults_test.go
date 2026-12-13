//go:build linux || darwin

package auth

import (
	"context"
	"errors"
	"fmt"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"testing"
	"time"
)

type forgedReplayPrincipal struct{ identitymodel.PrincipalContext }

func TestReplayRequiresAuthenticPrincipalAndTypedBodyCommitment(t *testing.T) {
	f, g := newReplayFixture(t)
	p := replayAgent(t, f, f.agentProof(t))
	var calls int
	effect := replayEffectCount(&calls)
	for _, which := range []string{"nil-principal", "forged-principal", "wrong-type", "wrong-hash", "nil-effect", "bad-id", "nil-context", "nil-service", "zero-service", "canceled", "expired", "future", "bad-clock"} {
		t.Run(which, func(t *testing.T) {
			principal := p
			input := replayInput(p, "check-op")
			s := g
			ctx := context.Background()
			fn := effect
			before := f.time
			defer func() { f.time = before }()
			want := error(domaincore.ErrAuthenticationFailed)
			switch which {
			case "nil-principal":
				principal = nil
			case "forged-principal":
				principal = forgedReplayPrincipal{p}
			case "wrong-type":
				input.BodyType = "wallet.other.v1"
			case "wrong-hash":
				input.BodyHash[0]++
			case "nil-effect":
				fn = nil
				want = domaincore.ErrInvalidArgument
			case "bad-id":
				input.OperationID = "../bad"
				want = domaincore.ErrInvalidArgument
			case "nil-context":
				ctx = nil
				want = domaincore.ErrInvalidArgument
			case "nil-service":
				s = nil
				want = domaincore.ErrReplayUnavailable
			case "zero-service":
				s = &ReplayGuard{}
				want = domaincore.ErrReplayUnavailable
			case "canceled":
				c, cancel := context.WithCancel(ctx)
				cancel()
				ctx = c
				want = context.Canceled
			case "expired":
				f.time = time.UnixMilli(int64(p.Expiry()))
				want = domaincore.ErrAuthenticationExpired
			case "future":
				f.time = time.UnixMilli(int64(p.IssuedAt())).Add(-31 * time.Second)
			case "bad-clock":
				f.time = time.Time{}
				want = domaincore.ErrAuthenticationFailed
			}
			r, e := s.Execute(ctx, principal, input, fn)
			assertReplayError(t, r, e, want)
		})
	}
	if calls != 0 {
		t.Fatal("untrusted input reached effect")
	}
	for _, opts := range []AuthenticationOptions{{}, {InstanceID: testInstance}} {
		_, e := NewReplayGuard(f.store, opts)
		expect(t, e, domaincore.ErrInvalidArgument)
	}
	_, e := NewReplayGuard(nil, f.s.opts)
	expect(t, e, domaincore.ErrInvalidArgument)
}

func TestReplayRevalidatesCredentialAtTransactionalBoundary(t *testing.T) {
	for _, which := range []string{"revoke-before", "suspend-resume-before", "revoke-effect"} {
		t.Run(which, func(t *testing.T) {
			f, g := newReplayFixture(t)
			p := replayAgent(t, f, f.agentProof(t))
			var calls int
			change := func(c context.Context, tx storageports.TxPorts) error {
				a := f.agentCredential
				a.Status = identitymodel.CredentialRevoked
				a.Version++
				a.UpdatedAt = a.UpdatedAt.Add(time.Nanosecond)
				if which == "suspend-resume-before" {
					a.Status = identitymodel.CredentialSuspended
				}
				if e := tx.Identity().CompareAndSetAgent(c, 1, a); e != nil {
					return e
				}
				if which == "suspend-resume-before" {
					a.Status = identitymodel.CredentialActive
					a.Version++
					a.UpdatedAt = a.UpdatedAt.Add(time.Nanosecond)
					return tx.Identity().CompareAndSetAgent(c, 2, a)
				}
				return nil
			}
			if which != "revoke-effect" {
				expect(t, f.store.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error { return change(tx.Context(), tx) }), nil)
			}
			effect := func(c context.Context, tx storageports.TxPorts, _ domaincore.OperationRef) ([]byte, error) {
				calls++
				if e := change(c, tx); e != nil {
					return nil, e
				}
				return []byte(`{"ok":true}`), nil
			}
			r, e := g.Execute(context.Background(), p, replayInput(p, "stale-op"), effect)
			assertReplayError(t, r, e, domaincore.ErrAuthenticationFailed)
			if which == "revoke-effect" {
				if calls != 1 {
					t.Fatal("did not exercise final credential gate")
				}
				expect(t, f.store.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error {
					a, e := tx.Identity().GetActiveAgent(tx.Context(), walletRef("a"))
					if e != nil {
						return e
					}
					if a.Version != 1 {
						t.Fatal("failed effect committed credential change")
					}
					return nil
				}), nil)
			} else if calls != 0 {
				t.Fatal("stale snapshot reached effect")
			}
		})
	}
}

type replayFaultRepository struct {
	storageports.ReplayRepository
	kind string
}

func (r replayFaultRepository) Get(c context.Context, ref identitymodel.ReplayRef) (identitymodel.ReplayRecord, error) {
	if r.kind == "zero-read" {
		return identitymodel.ReplayRecord{}, nil
	}
	if r.kind == "raw-read" {
		return identitymodel.ReplayRecord{}, fmt.Errorf("%s: %w", errorCanary, errors.New(errorCanary))
	}
	return r.ReplayRepository.Get(c, ref)
}

func (r replayFaultRepository) Consume(c context.Context, record identitymodel.ReplayRecord) error {
	if e := r.ReplayRepository.Consume(c, record); e != nil {
		return e
	}
	if r.kind == "after-consume" {
		return errors.New(errorCanary)
	}
	return nil
}

func (r replayFaultRepository) GetOwnerHead(c context.Context, id domaincore.InstanceID) (identitymodel.CommandChainHead, error) {
	if r.kind == "missing-head" {
		return identitymodel.CommandChainHead{}, domaincore.ErrNotFound
	}
	return r.ReplayRepository.GetOwnerHead(c, id)
}

type replayFaultTx struct {
	storageports.TxPorts
	kind string
}

func (tx replayFaultTx) Replay() storageports.ReplayRepository {
	return replayFaultRepository{tx.TxPorts.Replay(), tx.kind}
}

func TestReplayStorageFaultsNeverPublishPartialResult(t *testing.T) {
	for _, kind := range []string{"zero-read", "raw-read", "after-consume", "missing-head", "read-commit-unknown"} {
		t.Run(kind, func(t *testing.T) {
			f, g := newReplayFixture(t)
			p := replayOwner(t, f, f.ownerProof(t))
			var calls int
			g.store = uowFunc(func(c context.Context, fn func(storageports.TxPorts) error) error {
				return f.store.WithinTransaction(c, func(tx storageports.TxPorts) error {
					if kind == "read-commit-unknown" {
						return domaincore.ErrCommitUnknown
					}
					return fn(replayFaultTx{tx, kind})
				})
			})
			r, e := g.Execute(context.Background(), p, replayInput(p, "fault-op"), replayEffectCount(&calls))
			want := error(domaincore.ErrReplayUnavailable)
			if kind == "read-commit-unknown" {
				want = domaincore.ErrCommitUnknown
			}
			assertReplayError(t, r, e, want)
			if calls != 0 {
				t.Fatal("storage fault reached effect")
			}
			g.store = f.store
			_, e = g.Execute(context.Background(), p, replayInput(p, "fault-op"), replayEffectCount(&calls))
			expect(t, e, nil)
			if calls != 1 {
				t.Fatal("storage fault consumed proof")
			}
		})
	}
}

func TestReplayNeverReadsPrivateKeyStorage(t *testing.T) {
	f, g := newReplayFixture(t)
	p := replayAgent(t, f, f.agentProof(t))
	var calls int
	g.store = uowFunc(func(c context.Context, fn func(storageports.TxPorts) error) error {
		return f.store.WithinTransaction(c, func(tx storageports.TxPorts) error { return fn(publicAuthenticationTx{tx}) })
	})
	_, e := g.Execute(context.Background(), p, replayInput(p, "public-op"), replayEffectCount(&calls))
	expect(t, e, nil)
	if calls != 1 {
		t.Fatal("public verification failed")
	}
}

func TestReplayRevokedCallerCannotRetrieveCompletedResult(t *testing.T) {
	f, g := newReplayFixture(t)
	p := replayAgent(t, f, f.agentProof(t))
	var calls int
	_, e := g.Execute(context.Background(), p, replayInput(p, "completed-op"), replayEffectCount(&calls))
	expect(t, e, nil)
	expect(t, f.store.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error {
		a := f.agentCredential
		a.Status = identitymodel.CredentialRevoked
		a.Version++
		a.UpdatedAt = a.UpdatedAt.Add(time.Nanosecond)
		return tx.Identity().CompareAndSetAgent(tx.Context(), 1, a)
	}), nil)
	r, e := g.Execute(context.Background(), p, replayInput(p, "retry"), replayEffectCount(&calls))
	assertReplayError(t, r, e, domaincore.ErrAuthenticationFailed)
	if calls != 1 {
		t.Fatal("revoked caller repeated effect")
	}
}
