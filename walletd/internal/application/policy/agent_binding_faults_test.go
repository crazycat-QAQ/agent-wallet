//go:build linux || darwin

package policy_test

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	app "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/policy"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/policy"
	ports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

type bindingFaultTx struct {
	ports.TxPorts
	repo ports.IdentityRepository
}

func (t bindingFaultTx) Identity() ports.IdentityRepository { return t.repo }

type bindingFaultIdentity struct {
	ports.IdentityRepository
	failRead   string
	failure    error
	writeCount *int
	failWrite  int
	panicWrite bool
	afterWrite func()
}

func (r bindingFaultIdentity) GetLatestAgentBinding(c context.Context, w core.WalletRef) (identity.AgentCredential, error) {
	if r.failRead == "binding" {
		return identity.AgentCredential{}, r.failure
	}
	return r.IdentityRepository.GetLatestAgentBinding(c, w)
}
func (r bindingFaultIdentity) GetActiveAgent(c context.Context, w core.WalletRef) (identity.AgentCredential, error) {
	if r.failRead == "active" {
		return identity.AgentCredential{}, r.failure
	}
	return r.IdentityRepository.GetActiveAgent(c, w)
}
func (r bindingFaultIdentity) GetLatestAgent(c context.Context, w core.WalletRef, id string) (identity.AgentCredential, error) {
	if r.failRead == "subject" {
		return identity.AgentCredential{}, r.failure
	}
	return r.IdentityRepository.GetLatestAgent(c, w, id)
}
func (r bindingFaultIdentity) GetLatestAgentForKey(c context.Context, w core.WalletRef, id string, key identity.CredentialKey) (identity.AgentCredential, error) {
	if r.failRead == "key" {
		return identity.AgentCredential{}, r.failure
	}
	return r.IdentityRepository.GetLatestAgentForKey(c, w, id, key)
}
func (r bindingFaultIdentity) writeFault() error {
	if r.writeCount != nil {
		*r.writeCount++
		if *r.writeCount == r.failWrite {
			if r.panicWrite {
				panic("PRIVATE-STORAGE-PANIC")
			}
			return r.failure
		}
	}
	return nil
}
func (r bindingFaultIdentity) CreateAgent(c context.Context, v identity.AgentCredential) error {
	if e := r.writeFault(); e != nil {
		return e
	}
	e := r.IdentityRepository.CreateAgent(c, v)
	if e == nil && r.afterWrite != nil {
		r.afterWrite()
	}
	return e
}
func (r bindingFaultIdentity) CompareAndSetAgent(c context.Context, expected core.StateVersion, v identity.AgentCredential) error {
	if e := r.writeFault(); e != nil {
		return e
	}
	e := r.IdentityRepository.CompareAndSetAgent(c, expected, v)
	if e == nil && r.afterWrite != nil {
		r.afterWrite()
	}
	return e
}

func TestAgentBindingReadFailuresAreNotEmptyHistory(t *testing.T) {
	f := newBindingsFixture(t)
	a := f.authority(t, model.Manifest{})
	q := f.request(t, f.fields, f.agent, true)
	privateErr := errors.New("PRIVATE-SQL-DIAGNOSTIC")
	for _, stage := range []string{"binding", "active", "subject", "key"} {
		t.Run(stage, func(t *testing.T) {
			err := f.store.WithinTransaction(context.Background(), func(tx ports.TxPorts) error {
				fault := bindingFaultTx{tx, bindingFaultIdentity{IdentityRepository: tx.Identity(), failRead: stage, failure: privateErr}}
				p, e := f.manager.Prepare(fault.Context(), fault, a, q)
				if e != core.ErrAuthorizationUnavailable || p != nil || errors.Is(e, privateErr) {
					t.Fatal("read error interpreted as empty history", p, e)
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestAgentBindingEveryWriteFailureRollsBackToOriginal(t *testing.T) {
	for fail := 1; fail <= 3; fail++ {
		for _, panics := range []bool{false, true} {
			t.Run(string(rune('0'+fail))+map[bool]string{false: "error", true: "panic"}[panics], func(t *testing.T) {
				f := newBindingsFixture(t)
				empty := f.authority(t, model.Manifest{})
				q := f.request(t, f.fields, f.agent, true)
				original := f.apply(t, empty, f.prepare(t, empty, q))
				a := f.authority(t, q.Signed.Manifest)
				fields := f.next(t, q.Signed.Manifest)
				fields.Agent.AgentID = "replacement"
				key := bindingPrivate(43)
				fields.Agent.Key = testBindingKey(key)
				fields.Agent.BindingVersion = 2
				q = f.request(t, fields, key, true)
				prepared := f.prepare(t, a, q)
				count := 0
				err := f.store.WithinTransaction(context.Background(), func(tx ports.TxPorts) error {
					fault := bindingFaultTx{tx, bindingFaultIdentity{IdentityRepository: tx.Identity(), writeCount: &count, failWrite: fail, panicWrite: panics, failure: errors.New("PRIVATE-WRITE-DIAGNOSTIC")}}
					out, e := f.manager.Apply(fault.Context(), fault, a, prepared)
					if e != core.ErrAuthorizationUnavailable || !reflect.DeepEqual(out, app.BindingEffect{}) {
						t.Fatal("write failure leaked partial result", out, e)
					}
					return e
				})
				if err != core.ErrAuthorizationUnavailable {
					t.Fatal(err)
				}
				err = f.store.WithinTransaction(context.Background(), func(tx ports.TxPorts) error {
					got, e := tx.Identity().GetActiveAgent(tx.Context(), fields.Scope.Wallet)
					if e == nil && !model.SameAgentCredential(got, original.Credential) {
						t.Fatal("partial replacement survived rollback")
					}
					return e
				})
				if err != nil {
					t.Fatal(err)
				}
			})
		}
	}
}

func TestAgentBindingCancellationAndProofExpiryBeforePublication(t *testing.T) {
	for _, stage := range []string{"cancel-before", "cancel-after-write", "proof-expires-after-write", "manifest-expires-after-write", "clock-back-after-write"} {
		t.Run(stage, func(t *testing.T) {
			f := newBindingsFixture(t)
			a := f.authority(t, model.Manifest{})
			q := f.request(t, f.fields, f.agent, true)
			p := f.prepare(t, a, q)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if stage == "cancel-before" {
				cancel()
			}
			err := f.store.WithinTransaction(ctx, func(tx ports.TxPorts) error {
				hook := func() {
					switch stage {
					case "cancel-after-write":
						cancel()
					case "proof-expires-after-write":
						f.at = time.UnixMilli(int64(q.Possession.Message.Replay.Expiry)).UTC()
					case "manifest-expires-after-write":
						f.at = time.UnixMilli(int64(q.Signed.Manifest.Fields().ExpiresAt)).UTC()
					case "clock-back-after-write":
						f.at = f.at.Add(-time.Millisecond)
					}
				}
				fault := bindingFaultTx{tx, bindingFaultIdentity{IdentityRepository: tx.Identity(), afterWrite: hook}}
				out, e := f.manager.Apply(fault.Context(), fault, a, p)
				if e == nil || !reflect.DeepEqual(out, app.BindingEffect{}) {
					t.Fatal("expired/cancelled effect published", out, e)
				}
				return e
			})
			if err == nil {
				t.Fatal("unexpected successful commit")
			}
			err = f.store.WithinTransaction(context.Background(), func(tx ports.TxPorts) error {
				_, e := tx.Identity().GetLatestAgentBinding(tx.Context(), f.fields.Scope.Wallet)
				if !errors.Is(e, core.ErrNotFound) {
					t.Fatal("cancelled/expired write survived", e)
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestAgentBindingFreshOwnerWalletAndKeyReuseChecks(t *testing.T) {
	for _, change := range []string{"owner-status", "owner-CAS", "wallet-CAS", "wallet-unlocked"} {
		t.Run(change, func(t *testing.T) {
			f := newBindingsFixture(t)
			a := f.authority(t, model.Manifest{})
			q := f.request(t, f.fields, f.agent, true)
			p := f.prepare(t, a, q)
			err := f.store.WithinTransaction(context.Background(), func(tx ports.TxPorts) error {
				c := tx.Context()
				switch change {
				case "owner-status", "owner-CAS":
					o, e := tx.Identity().GetActiveOwner(c, f.fields.Scope.Wallet.InstanceID)
					if e != nil {
						return e
					}
					expected := o.Version
					o.Version++
					if change == "owner-status" {
						o.Status = identity.CredentialSuspended
					}
					return tx.Identity().CompareAndSetOwner(c, expected, o)
				default:
					w, e := tx.Wallets().Get(c, f.fields.Scope.Wallet)
					if e != nil {
						return e
					}
					expected := w.Version
					w.Version++
					if change == "wallet-unlocked" {
						w.State = core.WalletActive
					}
					return tx.Wallets().CompareAndSet(c, expected, w)
				}
			})
			if err != nil {
				t.Fatal(err)
			}
			err = f.store.WithinTransaction(context.Background(), func(tx ports.TxPorts) error {
				out, e := f.manager.Apply(tx.Context(), tx, a, p)
				if e == nil || !reflect.DeepEqual(out, app.BindingEffect{}) {
					t.Fatal("changed source accepted", e)
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
		})
	}
	f := newBindingsFixture(t)
	a := f.authority(t, model.Manifest{})
	q := f.request(t, f.fields, f.agent, true)
	original := f.apply(t, a, f.prepare(t, a, q))
	a = f.authority(t, q.Signed.Manifest)
	fields := f.next(t, q.Signed.Manifest)
	fields.Agent.AgentID = "another-agent"
	fields.Agent.BindingVersion = 2
	q = f.request(t, fields, f.agent, true)
	p := f.prepare(t, a, q)
	err := f.store.WithinTransaction(context.Background(), func(tx ports.TxPorts) error {
		out, e := f.manager.Apply(tx.Context(), tx, a, p)
		if e == nil || !reflect.DeepEqual(out, app.BindingEffect{}) {
			t.Fatal("same key moved to another Agent")
		}
		return e
	})
	if err == nil {
		t.Fatal("cross-identity key reuse committed")
	}
	f.assertAPIIdentity(t, original.Credential, f.agent, true)
}
