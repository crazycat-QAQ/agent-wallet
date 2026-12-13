//go:build linux || darwin

package auth

import (
	"context"
	"errors"
	"fmt"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	protocolports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"sync"
	"testing"
	"time"
)

type authenticationSignatureHook struct {
	protocolports.IdentitySignatures
	verify func(context.Context, identitymodel.IdentityPublicKey, identitymodel.SignedAgentRequest) error
}

func (h authenticationSignatureHook) VerifyAgentRequest(c context.Context, k identitymodel.IdentityPublicKey, m identitymodel.SignedAgentRequest) error {
	return h.verify(c, k, m)
}

func TestAuthenticationRejectsCredentialChangesDuringCrypto(t *testing.T) {
	for _, kind := range []string{"revoked", "suspend-resume", "expires", "canceled"} {
		t.Run(kind, func(t *testing.T) {
			f := newAuthenticationFixture(t)
			message := f.agentProof(t)
			base := f.s.signatures
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			f.s.signatures = authenticationSignatureHook{IdentitySignatures: base, verify: func(c context.Context, k identitymodel.IdentityPublicKey, m identitymodel.SignedAgentRequest) error {
				if e := base.VerifyAgentRequest(c, k, m); e != nil {
					return e
				}
				switch kind {
				case "revoked", "suspend-resume":
					// This transaction must succeed: crypto cannot hold the read Tx.
					expect(t, f.store.WithinTransaction(c, func(tx storageports.TxPorts) error {
						v := f.agentCredential
						v.Status = identitymodel.CredentialRevoked
						if kind == "suspend-resume" {
							v.Status = identitymodel.CredentialSuspended
						}
						v.Version++
						v.UpdatedAt = v.UpdatedAt.Add(time.Nanosecond)
						if e := tx.Identity().CompareAndSetAgent(tx.Context(), 1, v); e != nil {
							return e
						}
						if kind == "suspend-resume" {
							v.Status = identitymodel.CredentialActive
							v.Version++
							v.UpdatedAt = v.UpdatedAt.Add(time.Nanosecond)
							return tx.Identity().CompareAndSetAgent(tx.Context(), 2, v)
						}
						return nil
					}), nil)
				case "expires":
					f.time = time.UnixMilli(int64(m.Message.Replay.Expiry))
				case "canceled":
					cancel()
				}
				return nil
			}}
			p, e := f.s.VerifyAgentRequest(ctx, message)
			want := error(domaincore.ErrAuthenticationFailed)
			if kind == "expires" {
				want = domaincore.ErrAuthenticationExpired
			}
			if kind == "canceled" {
				want = context.Canceled
			}
			noPrincipal(t, p, e, want)
		})
	}
}

type authenticationCodecFault struct {
	protocolports.CanonicalCodec
	kind string
}

func (c authenticationCodecFault) HashAgentRequest(m identitymodel.AgentRequest) (identitymodel.MessageDigest, error) {
	if c.kind == "zero-hash" {
		return identitymodel.MessageDigest{}, nil
	}
	if c.kind == "hash-error" {
		return identitymodel.MessageDigest{1}, errors.New(errorCanary)
	}
	return c.CanonicalCodec.HashAgentRequest(m)
}

func (c authenticationCodecFault) EncodeSignedAgentRequest(m identitymodel.SignedAgentRequest) ([]byte, error) {
	if c.kind == "empty-wire" {
		return nil, nil
	}
	if c.kind == "encode-error" {
		return []byte(errorCanary), errors.New(errorCanary)
	}
	return c.CanonicalCodec.EncodeSignedAgentRequest(m)
}

func TestAuthenticationErrorsAndUncertainReadsReturnNoPrincipal(t *testing.T) {
	for _, kind := range []string{"storage", "wrapped-missing", "first-unknown", "second-unknown", "crypto", "zero-hash", "hash-error", "empty-wire", "encode-error"} {
		t.Run(kind, func(t *testing.T) {
			f := newAuthenticationFixture(t)
			message := f.agentProof(t)
			want := error(domaincore.ErrAuthenticationUnavailable)
			switch kind {
			case "storage":
				f.s.store = uowFunc(func(context.Context, func(storageports.TxPorts) error) error { return errors.New(errorCanary) })
			case "wrapped-missing":
				want = domaincore.ErrAuthenticationFailed
				f.s.store = uowFunc(func(context.Context, func(storageports.TxPorts) error) error {
					return fmt.Errorf("%s: %w", errorCanary, domaincore.ErrNotFound)
				})
			case "first-unknown", "second-unknown":
				calls := 0
				f.s.store = uowFunc(func(c context.Context, fn func(storageports.TxPorts) error) error {
					calls++
					if e := f.store.WithinTransaction(c, fn); e != nil {
						return e
					}
					if kind == "first-unknown" && calls == 1 || kind == "second-unknown" && calls == 2 {
						return domaincore.ErrCommitUnknown
					}
					return nil
				})
			case "crypto":
				f.s.signatures = authenticationSignatureHook{IdentitySignatures: f.s.signatures, verify: func(context.Context, identitymodel.IdentityPublicKey, identitymodel.SignedAgentRequest) error {
					return errors.Join(errors.New(errorCanary), domaincore.ErrIdentitySignatureInvalid)
				}}
				want = domaincore.ErrAuthenticationFailed
			default:
				f.s.codec = authenticationCodecFault{f.s.codec, kind}
			}
			p, e := f.s.VerifyAgentRequest(context.Background(), message)
			noPrincipal(t, p, e, want)
			assertSanitizedFailure(t, p, e, want, errors.New(errorCanary))
		})
	}
}

func TestAuthenticatorRequiresActiveCredentialAndStrictPublicKey(t *testing.T) {
	for _, kind := range []string{"candidate", "weak-key"} {
		t.Run(kind, func(t *testing.T) {
			f := newAuthenticationFixture(t)
			message := f.agentProof(t)
			candidate := f.agentCredential.Clone()
			candidatePrivate := authenticationPrivate(t, 54)
			candidate.Key = publicCredential(candidatePrivate)
			candidate.Ref.AgentID = "new-agent"
			candidate.BindingVersion = 2
			candidate.Status = identitymodel.CredentialCandidate
			if kind == "weak-key" {
				candidate.Key.PublicKey = identitymodel.IdentityPublicKey{1}
				candidate.Key.KeyID = identitymodel.IdentityKeyID(candidate.Key.PublicKey)
				candidate.Status = identitymodel.CredentialActive
			}
			expect(t, f.store.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error {
				if kind == "weak-key" {
					old := f.agentCredential
					old.Status = identitymodel.CredentialRevoked
					old.Version++
					old.UpdatedAt = old.UpdatedAt.Add(time.Nanosecond)
					if e := tx.Identity().CompareAndSetAgent(tx.Context(), 1, old); e != nil {
						return e
					}
				}
				return tx.Identity().CreateAgent(tx.Context(), candidate)
			}), nil)
			message.Message.AgentID = candidate.Ref.AgentID
			message.Message.Header.KeyID = candidate.Key.KeyID
			f.signAgent(t, &message, candidatePrivate)
			p, e := f.s.VerifyAgentRequest(context.Background(), message)
			noPrincipal(t, p, e, domaincore.ErrAuthenticationFailed)
		})
	}
}

func TestAuthenticationSnapshotSurvivesCallerMutationAndConcurrentReads(t *testing.T) {
	f := newAuthenticationFixture(t)
	message := f.agentProof(t)
	// Serialize this test Store's fail-fast transaction admission, so the test
	// isolates concurrent authenticator/codec/immutable-output behavior.
	var transactions sync.Mutex
	f.s.store = uowFunc(func(c context.Context, fn func(storageports.TxPorts) error) error {
		transactions.Lock()
		defer transactions.Unlock()
		return f.store.WithinTransaction(c, fn)
	})
	var wg sync.WaitGroup
	for range 12 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 3 {
				p, e := f.s.VerifyAgentRequest(context.Background(), message)
				if e != nil || p == nil {
					t.Error("concurrent authentication failed", e)
					return
				}
				scopes := p.Scopes()
				scopes[0] = "changed"
				if p.Scopes()[0] != "transaction.confirm" {
					t.Error("mutable scope output")
				}
			}
		}()
	}
	wg.Wait()
	p, e := f.s.VerifyAgentRequest(context.Background(), message)
	expect(t, e, nil)
	expect(t, f.store.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error {
		v := f.agentCredential
		v.Status = identitymodel.CredentialRevoked
		v.Version++
		v.UpdatedAt = v.UpdatedAt.Add(time.Nanosecond)
		return tx.Identity().CompareAndSetAgent(tx.Context(), 1, v)
	}), nil)
	if p.CredentialRecordVersion() != 1 || p.Scopes()[0] != "transaction.confirm" {
		t.Fatal("principal changed after construction")
	}
	newPrincipal, e := f.s.VerifyAgentRequest(context.Background(), message)
	noPrincipal(t, newPrincipal, e, domaincore.ErrAuthenticationFailed)
}

func TestOwnerAndPeerAuthenticationRequireCurrentActiveCredentials(t *testing.T) {
	for _, kind := range []string{"owner", "peer"} {
		for _, status := range []identitymodel.CredentialStatus{identitymodel.CredentialSuspended, identitymodel.CredentialRevoked} {
			t.Run(kind+"/"+string(status), func(t *testing.T) {
				f := newAuthenticationFixture(t)
				expect(t, f.store.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error {
					if kind == "owner" {
						v, e := tx.Identity().GetActiveOwner(tx.Context(), testInstance)
						if e != nil {
							return e
						}
						v.Status = status
						v.Version++
						v.UpdatedAt = v.UpdatedAt.Add(time.Nanosecond)
						return tx.Identity().CompareAndSetOwner(tx.Context(), 1, v)
					}
					v := f.deviceCredential
					v.Status = status
					v.Version++
					v.UpdatedAt = v.UpdatedAt.Add(time.Nanosecond)
					return tx.Identity().CompareAndSetDevice(tx.Context(), 1, v)
				}), nil)
				if kind == "owner" {
					p, e := f.s.VerifyOwnerCommand(context.Background(), f.ownerProof(t))
					noPrincipal(t, p, e, domaincore.ErrAuthenticationFailed)
				} else {
					p, e := f.s.VerifyPeerEnvelope(context.Background(), f.peerProof(t))
					noPrincipal(t, p, e, domaincore.ErrAuthenticationFailed)
				}
			})
		}
	}
}

func TestAuthenticationRejectsOldAgentGenerationAfterReplacement(t *testing.T) {
	f := newAuthenticationFixture(t)
	oldProof := f.agentProof(t)
	newKey := authenticationPrivate(t, 54)
	next := f.agentCredential.Clone()
	next.Ref.CredentialVersion = 2
	next.BindingVersion = 2
	next.Key = publicCredential(newKey)
	next.Status = identitymodel.CredentialCandidate
	expect(t, f.store.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error {
		if e := tx.Identity().CreateAgent(tx.Context(), next); e != nil {
			return e
		}
		old := f.agentCredential
		old.Status = identitymodel.CredentialRevoked
		old.Version++
		old.UpdatedAt = old.UpdatedAt.Add(time.Nanosecond)
		if e := tx.Identity().CompareAndSetAgent(tx.Context(), 1, old); e != nil {
			return e
		}
		next.Status = identitymodel.CredentialActive
		next.Version++
		next.UpdatedAt = next.UpdatedAt.Add(time.Nanosecond)
		return tx.Identity().CompareAndSetAgent(tx.Context(), 1, next)
	}), nil)
	p, e := f.s.VerifyAgentRequest(context.Background(), oldProof)
	noPrincipal(t, p, e, domaincore.ErrAuthenticationFailed)
	newProof := oldProof
	newProof.Message.Header.CredentialVersion = 2
	newProof.Message.Header.KeyID = next.Key.KeyID
	f.signAgent(t, &newProof, newKey)
	p, e = f.s.VerifyAgentRequest(context.Background(), newProof)
	expect(t, e, nil)
	if p.CredentialVersion() != 2 || p.BindingVersion() != 2 || p.CredentialRecordVersion() != 2 {
		t.Fatal("principal does not use active generation")
	}
}

type publicAuthenticationTx struct{ storageports.TxPorts }

func (publicAuthenticationTx) Secrets() storageports.SecretBlobStore {
	panic("authentication read private storage")
}

func (publicAuthenticationTx) InstanceKeys() storageports.InstanceKeyEnvelopeStore {
	panic("authentication read IDK wrapper")
}

func (publicAuthenticationTx) WalletKeys() storageports.WalletKeyEnvelopeStore {
	panic("authentication read WDK wrapper")
}

func TestAuthenticationUsesOnlyPublicIdentityStorage(t *testing.T) {
	f := newAuthenticationFixture(t)
	f.s.store = uowFunc(func(c context.Context, fn func(storageports.TxPorts) error) error {
		return f.store.WithinTransaction(c, func(tx storageports.TxPorts) error { return fn(publicAuthenticationTx{tx}) })
	})
	_, e := f.s.VerifyAgentRequest(context.Background(), f.agentProof(t))
	expect(t, e, nil)
	_, e = f.s.VerifyOwnerCommand(context.Background(), f.ownerProof(t))
	expect(t, e, nil)
	_, e = f.s.VerifyRecoveryCommand(context.Background(), f.recoveryProof(t))
	expect(t, e, nil)
	_, e = f.s.VerifyPeerEnvelope(context.Background(), f.peerProof(t))
	expect(t, e, nil)
}
