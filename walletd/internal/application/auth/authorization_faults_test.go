//go:build linux || darwin

package auth

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"sync"
	"testing"
	"time"
)

func TestAPIAuthorizationRejectsUntrustedInputsAndInvalidClock(t *testing.T) {
	f, a := authorizationFixture(t, domaincore.RoleLocal, nil)
	target := authorizationTarget(identitymodel.ResourceWallet, "a")
	p := authorizationProof(t, f, identitymodel.PrincipalAgent, identitymodel.DomainAgentRequest, "wallet.read.v1", target)
	for _, which := range []string{"nil-principal", "typed-nil", "forged", "nil-context", "nil-service", "zero-service", "expired", "future", "bad-clock", "canceled", "deadline"} {
		t.Run(which, func(t *testing.T) {
			s := a
			principal := p
			ctx := context.Background()
			previous := f.time
			defer func() { f.time = previous }()
			want := error(domaincore.ErrAuthorizationDenied)
			switch which {
			case "nil-principal":
				principal = nil
			case "typed-nil":
				var nilPrincipal *principalContext
				principal = nilPrincipal
			case "forged":
				principal = forgedReplayPrincipal{p}
			case "nil-context":
				ctx = nil
				want = domaincore.ErrInvalidArgument
			case "nil-service":
				s = nil
				want = domaincore.ErrAuthorizationUnavailable
			case "zero-service":
				s = &APIAuthorizer{}
				want = domaincore.ErrAuthorizationUnavailable
			case "expired":
				f.time = time.UnixMilli(int64(p.Expiry()))
			case "future":
				f.time = time.UnixMilli(int64(p.IssuedAt())).Add(-31 * time.Second)
			case "bad-clock":
				f.time = time.Time{}
				want = domaincore.ErrAuthorizationUnavailable
			case "canceled":
				c, cancel := context.WithCancel(ctx)
				cancel()
				ctx = c
				want = context.Canceled
			case "deadline":
				c, cancel := context.WithDeadline(ctx, time.Now().Add(-time.Second))
				defer cancel()
				ctx = c
				want = context.DeadlineExceeded
			}
			expect(t, s.Authorize(ctx, principal, identitymodel.ActionWalletRead, target), want)
		})
	}
	for _, opts := range []AuthenticationOptions{{}, {InstanceID: testInstance}} {
		_, e := NewAPIAuthorizer(f.store, opts)
		expect(t, e, domaincore.ErrInvalidArgument)
	}
	_, e := NewAPIAuthorizer(nil, f.s.opts)
	expect(t, e, domaincore.ErrInvalidArgument)
	wrongInstance, e := NewAPIAuthorizer(f.store, AuthenticationOptions{InstanceID: "other", NodeRole: domaincore.RoleLocal})
	expect(t, e, nil)
	expect(t, wrongInstance.Authorize(context.Background(), p, identitymodel.ActionWalletRead, target), domaincore.ErrAuthorizationDenied)
	// Configured role cannot override the immutable stored role, even for an
	// Owner action otherwise permitted on both node types.
	owner := authorizationProof(t, f, identitymodel.PrincipalOwner, identitymodel.DomainOwnerCommand, "instance.seal.v1", authorizationTarget(identitymodel.ResourceInstance, ""))
	wrongRole, e := NewAPIAuthorizer(f.store, AuthenticationOptions{InstanceID: testInstance, NodeRole: domaincore.RolePolicy})
	expect(t, e, nil)
	wrongRole.now = a.now
	expect(t, wrongRole.Authorize(context.Background(), owner, identitymodel.ActionInstanceSeal, owner.Resource()), domaincore.ErrAuthorizationDenied)
}

func TestAPIAuthorizationRejectsStaleAgentOwnerAndDeviceSnapshots(t *testing.T) {
	for _, kind := range []identitymodel.PrincipalType{identitymodel.PrincipalAgent, identitymodel.PrincipalOwner, identitymodel.PrincipalDevice} {
		for _, transition := range []string{"suspend", "revoke", "suspend-resume"} {
			t.Run(string(kind)+"/"+transition, func(t *testing.T) {
				role := domaincore.RoleLocal
				action := identitymodel.ActionWalletRead
				d := identitymodel.DomainAgentRequest
				body := identitymodel.BodyType("wallet.read.v1")
				target := authorizationTarget(identitymodel.ResourceWallet, "a")
				if kind == identitymodel.PrincipalOwner {
					action, d, body, target = identitymodel.ActionInstanceSeal, identitymodel.DomainOwnerCommand, "instance.seal.v1", authorizationTarget(identitymodel.ResourceInstance, "")
				}
				if kind == identitymodel.PrincipalDevice {
					role, action, d, body, target = domaincore.RolePolicy, identitymodel.ActionPeerPairingClaim, identitymodel.DomainPeerEnvelope, "pairing.claim.v1", authorizationTarget(identitymodel.ResourceInstance, "")
				}
				f, a := authorizationFixture(t, role, nil)
				p := authorizationProof(t, f, kind, d, body, target)
				expect(t, a.Authorize(context.Background(), p, action, target), nil)
				expect(t, f.store.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error {
					c := tx.Context()
					status := identitymodel.CredentialSuspended
					if transition == "revoke" {
						status = identitymodel.CredentialRevoked
					}
					switch kind {
					case identitymodel.PrincipalAgent:
						v := f.agentCredential
						v.Status = status
						v.Version++
						v.UpdatedAt = v.UpdatedAt.Add(time.Nanosecond)
						if e := tx.Identity().CompareAndSetAgent(c, 1, v); e != nil {
							return e
						}
						if transition == "suspend-resume" {
							v.Status = identitymodel.CredentialActive
							v.Version++
							v.UpdatedAt = v.UpdatedAt.Add(time.Nanosecond)
							return tx.Identity().CompareAndSetAgent(c, 2, v)
						}
					case identitymodel.PrincipalOwner:
						v, e := tx.Identity().GetActiveOwner(c, testInstance)
						if e != nil {
							return e
						}
						v.Status = status
						v.Version++
						v.UpdatedAt = v.UpdatedAt.Add(time.Nanosecond)
						if e = tx.Identity().CompareAndSetOwner(c, 1, v); e != nil {
							return e
						}
						if transition == "suspend-resume" {
							v.Status = identitymodel.CredentialActive
							v.Version++
							v.UpdatedAt = v.UpdatedAt.Add(time.Nanosecond)
							return tx.Identity().CompareAndSetOwner(c, 2, v)
						}
					case identitymodel.PrincipalDevice:
						v := f.deviceCredential
						v.Status = status
						v.Version++
						v.UpdatedAt = v.UpdatedAt.Add(time.Nanosecond)
						if e := tx.Identity().CompareAndSetDevice(c, 1, v); e != nil {
							return e
						}
						if transition == "suspend-resume" {
							v.Status = identitymodel.CredentialActive
							v.Version++
							v.UpdatedAt = v.UpdatedAt.Add(time.Nanosecond)
							return tx.Identity().CompareAndSetDevice(c, 2, v)
						}
					}
					return nil
				}), nil)
				expect(t, a.Authorize(context.Background(), p, action, target), domaincore.ErrAuthorizationDenied)
				if transition == "suspend-resume" {
					fresh := authorizationProof(t, f, kind, d, body, target)
					expect(t, a.Authorize(context.Background(), fresh, action, target), nil)
				}
			})
		}
	}
}

func TestAPIAuthorizationChecksPeerSenderDirection(t *testing.T) {
	f, a := authorizationFixture(t, domaincore.RolePolicy, nil)
	key := authenticationPrivate(t, 59)
	pub := publicCredential(key)
	peer := f.deviceCredential
	peer.Ref.DeviceID = hex.EncodeToString(pub.KeyID[:])
	peer.SubjectInstanceID = "another-policy"
	peer.NodeRole = domaincore.RolePolicy
	peer.Key = pub
	expect(t, f.store.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error { return tx.Identity().CreateDevice(tx.Context(), peer) }), nil)
	f.peer, f.deviceCredential = key, peer
	p := authorizationProof(t, f, identitymodel.PrincipalDevice, identitymodel.DomainPeerEnvelope, "pairing.claim.v1", authorizationTarget(identitymodel.ResourceInstance, ""))
	expect(t, a.Authorize(context.Background(), p, identitymodel.ActionPeerPairingClaim, p.Resource()), domaincore.ErrAuthorizationDenied)
}

func TestAPIAuthorizationFailsClosedOnStorageAndFinalTimeFailures(t *testing.T) {
	for _, which := range []string{"raw", "wrapped", "joined", "commit-unknown", "expired-after-read", "canceled-after-read"} {
		t.Run(which, func(t *testing.T) {
			f, a := authorizationFixture(t, domaincore.RoleLocal, nil)
			p := authorizationProof(t, f, identitymodel.PrincipalAgent, identitymodel.DomainAgentRequest, "wallet.read.v1", authorizationTarget(identitymodel.ResourceWallet, "a"))
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			a.store = uowFunc(func(c context.Context, fn func(storageports.TxPorts) error) error {
				switch which {
				case "raw":
					return errors.New(errorCanary)
				case "wrapped":
					return fmt.Errorf("%s: %w", errorCanary, domaincore.ErrStorageFailure)
				case "joined":
					return errors.Join(errors.New(errorCanary), domaincore.ErrStorageUnavailable)
				}
				if e := f.store.WithinTransaction(c, fn); e != nil {
					return e
				}
				switch which {
				case "commit-unknown":
					return domaincore.ErrCommitUnknown
				case "expired-after-read":
					f.time = time.UnixMilli(int64(p.Expiry()))
				case "canceled-after-read":
					cancel()
				}
				return nil
			})
			want := error(domaincore.ErrAuthorizationUnavailable)
			if which == "expired-after-read" {
				want = domaincore.ErrAuthorizationDenied
			}
			if which == "canceled-after-read" {
				want = context.Canceled
			}
			expect(t, a.Authorize(ctx, p, identitymodel.ActionWalletRead, p.Resource()), want)
		})
	}
}

func TestAPIAuthorizationConcurrentReadsShareNoMutableState(t *testing.T) {
	f, a := authorizationFixture(t, domaincore.RoleLocal, nil)
	p := authorizationProof(t, f, identitymodel.PrincipalAgent, identitymodel.DomainAgentRequest, "wallet.read.v1", authorizationTarget(identitymodel.ResourceWallet, "a"))
	var lock sync.Mutex
	// Test admission serializes this Store's fail-fast UoW while callers share
	// the authorizer and immutable principal. Production does not auto-retry.
	a.store = uowFunc(func(c context.Context, fn func(storageports.TxPorts) error) error {
		lock.Lock()
		defer lock.Unlock()
		return f.store.WithinTransaction(c, fn)
	})
	var wg sync.WaitGroup
	out := make(chan error, 16)
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			out <- a.Authorize(context.Background(), p, identitymodel.ActionWalletRead, p.Resource())
		}()
	}
	wg.Wait()
	close(out)
	for e := range out {
		expect(t, e, nil)
	}
}
