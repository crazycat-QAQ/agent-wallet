//go:build linux || darwin

package auth

import (
	"context"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"testing"
	"time"
)

func TestAPIAuthorizationPrecedesReplayIncludingCachedResults(t *testing.T) {
	f, a := authorizationFixture(t, domaincore.RoleLocal, nil)
	p := authorizationProof(t, f, identitymodel.PrincipalAgent, identitymodel.DomainAgentRequest, "wallet.read.v1", authorizationTarget(identitymodel.ResourceWallet, "a"))
	g, e := NewReplayGuard(f.store, f.s.opts)
	expect(t, e, nil)
	g.now = a.now
	var effects int
	invoke := func(action identitymodel.APIAction) (identitymodel.ReplayResult, error) {
		if e := a.Authorize(context.Background(), p, action, p.Resource()); e != nil {
			return identitymodel.ReplayResult{}, e
		}
		return g.Execute(context.Background(), p, replayInput(p, "authorized-op"), replayEffectCount(&effects))
	}
	r, e := invoke(identitymodel.ActionTransactionConfirm)
	assertReplayError(t, r, e, domaincore.ErrAuthorizationDenied)
	r, e = invoke(identitymodel.ActionWalletRead)
	expect(t, e, nil)
	if r.Replayed || effects != 1 {
		t.Fatal("fresh authorized effect failed")
	}
	// The replay result exists, but a different route/action still cannot read it.
	r, e = invoke(identitymodel.ActionTransactionConfirm)
	assertReplayError(t, r, e, domaincore.ErrAuthorizationDenied)
	r, e = invoke(identitymodel.ActionWalletRead)
	expect(t, e, nil)
	if !r.Replayed || effects != 1 {
		t.Fatal("authorized retry repeated effect")
	}
	expect(t, f.store.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error {
		v := f.agentCredential
		v.Status = identitymodel.CredentialRevoked
		v.Version++
		v.UpdatedAt = v.UpdatedAt.Add(time.Nanosecond)
		return tx.Identity().CompareAndSetAgent(tx.Context(), 1, v)
	}), nil)
	r, e = invoke(identitymodel.ActionWalletRead)
	assertReplayError(t, r, e, domaincore.ErrAuthorizationDenied)
	if effects != 1 {
		t.Fatal("denied caller repeated effect")
	}
}

func TestAPIAuthorizationIsSnapshotAndReplayRetainsFinalCredentialGate(t *testing.T) {
	f, a := authorizationFixture(t, domaincore.RoleLocal, nil)
	p := authorizationProof(t, f, identitymodel.PrincipalAgent, identitymodel.DomainAgentRequest, "wallet.read.v1", authorizationTarget(identitymodel.ResourceWallet, "a"))
	expect(t, a.Authorize(context.Background(), p, identitymodel.ActionWalletRead, p.Resource()), nil)
	expect(t, f.store.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error {
		v := f.agentCredential
		v.Status = identitymodel.CredentialRevoked
		v.Version++
		v.UpdatedAt = v.UpdatedAt.Add(time.Nanosecond)
		return tx.Identity().CompareAndSetAgent(tx.Context(), 1, v)
	}), nil)
	g, e := NewReplayGuard(f.store, f.s.opts)
	expect(t, e, nil)
	g.now = a.now
	var effects int
	r, e := g.Execute(context.Background(), p, replayInput(p, "revoked-between-gates"), replayEffectCount(&effects))
	assertReplayError(t, r, e, domaincore.ErrAuthenticationFailed)
	if effects != 0 {
		t.Fatal("authorization became a persistent permission")
	}
}
