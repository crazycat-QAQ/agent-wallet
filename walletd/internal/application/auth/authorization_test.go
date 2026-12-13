//go:build linux || darwin

package auth

import (
	"context"
	"crypto/ed25519"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"slices"
	"testing"
	"time"
)

var agentAPIActions = []identitymodel.APIAction{
	identitymodel.ActionWalletRead, identitymodel.ActionAddressDerive, identitymodel.ActionTransactionPrepare,
	identitymodel.ActionTransactionConfirm, identitymodel.ActionTransactionRead, identitymodel.ActionTransactionWait,
	identitymodel.ActionTransactionSignedPayload, identitymodel.ActionTransactionReportBroadcast,
	identitymodel.ActionTransactionReconcile, identitymodel.ActionTransactionSpeedup, identitymodel.ActionTransactionCancel, identitymodel.ActionEventsRead,
}

func authorizationFixture(t *testing.T, role domaincore.NodeRole, scopes []string) (*authenticationFixture, *APIAuthorizer) {
	t.Helper()
	f := newAuthenticationFixtureForRole(t, role, scopes)
	seedServiceWallet(t, f.store, walletRef("mpc"), domaincore.WalletMPC2of2)
	expect(t, f.store.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error {
		h, e := tx.Replay().GetOwnerHead(tx.Context(), testInstance)
		if e != nil {
			return e
		}
		f.time = h.CreatedAt.Add(time.Minute)
		return nil
	}), nil)
	a, e := NewAPIAuthorizer(f.store, f.s.opts)
	expect(t, e, nil)
	a.now = func() time.Time { return f.time }
	return f, a
}

func authorizationProof(t *testing.T, f *authenticationFixture, kind identitymodel.PrincipalType, d identitymodel.MessageDomain, body identitymodel.BodyType, target identitymodel.MessageResource) identitymodel.PrincipalContext {
	t.Helper()
	ctx := context.Background()
	switch kind {
	case identitymodel.PrincipalAgent:
		m := f.agentProof(t)
		m.Message.Header.BodyType = body
		m.Message.Header.Resource = target
		return replayAgent(t, f, m)
	case identitymodel.PrincipalOwner:
		m := f.ownerProof(t)
		m.Message.Header.BodyType = body
		m.Message.Header.Resource = target
		if d == identitymodel.DomainRecoveryCommand {
			r := identitymodel.SignedRecoveryCommand{Message: identitymodel.RecoveryCommand(m.Message)}
			r.Message.Header.Domain = d
			h, e := f.s.codec.HashRecoveryCommand(r.Message)
			expect(t, e, nil)
			r.Signature = identitymodel.MessageSignature(ed25519.Sign(f.owner, h[:]))
			p, e := f.s.VerifyRecoveryCommand(ctx, r)
			expect(t, e, nil)
			return p
		}
		return replayOwner(t, f, m)
	case identitymodel.PrincipalDevice:
		m := f.peerProof(t)
		m.Message.Header.BodyType = body
		m.Message.Header.Resource = target
		f.signPeer(t, &m)
		p, e := f.s.VerifyPeerEnvelope(ctx, m)
		expect(t, e, nil)
		return p
	default:
		t.Fatal("invalid test principal kind")
		return nil
	}
}

func authorizationTarget(kind identitymodel.ResourceKind, wallet string) identitymodel.MessageResource {
	r := identitymodel.MessageResource{Kind: kind, InstanceID: testInstance}
	if kind == identitymodel.ResourceWallet {
		r.WalletID = domaincore.WalletID(wallet)
	}
	return r
}

func TestAPIAuthorizationClosedMatrixAcrossIdentitiesAndNodeRoles(t *testing.T) {
	type expectation struct {
		action        identitymodel.APIAction
		kind          identitymodel.PrincipalType
		d             identitymodel.MessageDomain
		body          identitymodel.BodyType
		resource      identitymodel.ResourceKind
		local, policy bool
		mpc           bool
	}
	var cases []expectation
	var scopes []string
	for _, action := range agentAPIActions {
		cases = append(cases, expectation{action, identitymodel.PrincipalAgent, identitymodel.DomainAgentRequest, identitymodel.BodyType(string(action) + ".v1"), identitymodel.ResourceWallet, true, false, false})
		scopes = append(scopes, string(action))
	}
	for _, action := range []identitymodel.APIAction{identitymodel.ActionInstanceSeal, identitymodel.ActionInstanceUnseal, identitymodel.ActionOwnerRotate, identitymodel.ActionDeviceRotate} {
		cases = append(cases, expectation{action, identitymodel.PrincipalOwner, identitymodel.DomainOwnerCommand, identitymodel.BodyType(string(action) + ".v1"), identitymodel.ResourceInstance, true, true, false})
	}
	for _, action := range []identitymodel.APIAction{identitymodel.ActionWalletCreate, identitymodel.ActionWalletImport} {
		cases = append(cases, expectation{action, identitymodel.PrincipalOwner, identitymodel.DomainOwnerCommand, identitymodel.BodyType(string(action) + ".v1"), identitymodel.ResourceInstance, true, false, false})
	}
	for _, action := range []identitymodel.APIAction{identitymodel.ActionAgentEnroll, identitymodel.ActionAgentRotate, identitymodel.ActionAgentRevoke, identitymodel.ActionWalletLock, identitymodel.ActionWalletUnlock, identitymodel.ActionPolicyRead, identitymodel.ActionPolicyWrite} {
		cases = append(cases, expectation{action, identitymodel.PrincipalOwner, identitymodel.DomainOwnerCommand, identitymodel.BodyType(string(action) + ".v1"), identitymodel.ResourceWallet, true, true, false})
	}
	cases = append(cases, expectation{identitymodel.ActionRecoveryStart, identitymodel.PrincipalOwner, identitymodel.DomainRecoveryCommand, "recovery.start.v1", identitymodel.ResourceWallet, true, true, true}, expectation{identitymodel.ActionPeerPairingClaim, identitymodel.PrincipalDevice, identitymodel.DomainPeerEnvelope, "pairing.claim.v1", identitymodel.ResourceInstance, false, true, false}, expectation{identitymodel.ActionPeerWalletState, identitymodel.PrincipalDevice, identitymodel.DomainPeerEnvelope, "wallet.state.v1", identitymodel.ResourceWallet, false, true, true}, expectation{identitymodel.ActionPeerAuthorizationEvaluate, identitymodel.PrincipalDevice, identitymodel.DomainPeerEnvelope, "authorization.evaluate.v1", identitymodel.ResourceWallet, false, true, true})
	cases = append(cases, expectation{identitymodel.ActionMPCWalletUnlock, identitymodel.PrincipalOwner, identitymodel.DomainOwnerCommand, "mpc.wallet.unlock.v1", identitymodel.ResourceWallet, true, true, true})
	if len(cases) != 30 {
		t.Fatal("incomplete independent authorization matrix")
	}
	slices.Sort(scopes)
	for _, role := range []domaincore.NodeRole{domaincore.RoleLocal, domaincore.RolePolicy} {
		t.Run(string(role), func(t *testing.T) {
			f, a := authorizationFixture(t, role, scopes)
			for _, tc := range cases {
				t.Run(string(tc.action), func(t *testing.T) {
					for _, kind := range []identitymodel.PrincipalType{identitymodel.PrincipalAgent, identitymodel.PrincipalOwner, identitymodel.PrincipalDevice} {
						target := authorizationTarget(tc.resource, "a")
						if tc.mpc {
							target.WalletID = "mpc"
						}
						// Agent proofs are wallet-scoped even when claiming an Admin action.
						if kind == identitymodel.PrincipalAgent {
							target = authorizationTarget(identitymodel.ResourceWallet, "a")
						}
						d := tc.d
						if kind == identitymodel.PrincipalOwner && tc.d != identitymodel.DomainRecoveryCommand {
							d = identitymodel.DomainOwnerCommand
						}
						p := authorizationProof(t, f, kind, d, tc.body, target)
						want := error(domaincore.ErrAuthorizationDenied)
						if kind == tc.kind && (role == domaincore.RoleLocal && tc.local || role == domaincore.RolePolicy && tc.policy) {
							want = nil
						}
						expect(t, a.Authorize(context.Background(), p, tc.action, target), want)
					}
				})
			}
		})
	}
}

func TestAPIAuthorizationRequiresExactScopeBodyAndResource(t *testing.T) {
	f, a := authorizationFixture(t, domaincore.RoleLocal, []string{"transaction.confirm.extra", "wallet.read"})
	target := authorizationTarget(identitymodel.ResourceWallet, "a")
	p := authorizationProof(t, f, identitymodel.PrincipalAgent, identitymodel.DomainAgentRequest, "transaction.confirm.v1", target)
	expect(t, a.Authorize(context.Background(), p, identitymodel.ActionTransactionConfirm, target), domaincore.ErrAuthorizationDenied)
	p = authorizationProof(t, f, identitymodel.PrincipalAgent, identitymodel.DomainAgentRequest, "wallet.read.v1", target)
	expect(t, a.Authorize(context.Background(), p, identitymodel.ActionWalletRead, target), nil)
	for _, action := range []identitymodel.APIAction{"", "wallet.*", "wallet.read.extra", "wallet.read.v2", "instance.initialize", "operations.health", "transaction.confirm.extra", "recovery.confirm", "peer.mpc.session"} {
		expect(t, a.Authorize(context.Background(), p, action, target), domaincore.ErrAuthorizationDenied)
	}
	for _, actual := range []identitymodel.MessageResource{authorizationTarget(identitymodel.ResourceWallet, "b"), authorizationTarget(identitymodel.ResourceInstance, ""), {Kind: identitymodel.ResourceWallet, InstanceID: "foreign", WalletID: "a"}, {Kind: identitymodel.ResourceWallet, InstanceID: testInstance}} {
		expect(t, a.Authorize(context.Background(), p, identitymodel.ActionWalletRead, actual), domaincore.ErrAuthorizationDenied)
	}
	p = authorizationProof(t, f, identitymodel.PrincipalAgent, identitymodel.DomainAgentRequest, "wallet.read-other.v1", target)
	expect(t, a.Authorize(context.Background(), p, identitymodel.ActionWalletRead, target), domaincore.ErrAuthorizationDenied)
	// An Agent may sign a syntactically valid Admin body label without elevation.
	p = authorizationProof(t, f, identitymodel.PrincipalAgent, identitymodel.DomainAgentRequest, "owner.rotate.v1", target)
	expect(t, a.Authorize(context.Background(), p, identitymodel.ActionOwnerRotate, target), domaincore.ErrAuthorizationDenied)
}

func TestAPIAuthorizationSeparatesOwnerAndRecoveryDomains(t *testing.T) {
	f, a := authorizationFixture(t, domaincore.RoleLocal, nil)
	target := authorizationTarget(identitymodel.ResourceWallet, "mpc")
	p := authorizationProof(t, f, identitymodel.PrincipalOwner, identitymodel.DomainOwnerCommand, "recovery.start.v1", target)
	expect(t, a.Authorize(context.Background(), p, identitymodel.ActionRecoveryStart, target), domaincore.ErrAuthorizationDenied)
	p = authorizationProof(t, f, identitymodel.PrincipalOwner, identitymodel.DomainRecoveryCommand, "policy.write.v1", target)
	expect(t, a.Authorize(context.Background(), p, identitymodel.ActionPolicyWrite, target), domaincore.ErrAuthorizationDenied)
	p = authorizationProof(t, f, identitymodel.PrincipalOwner, identitymodel.DomainRecoveryCommand, "recovery.start.v1", target)
	expect(t, a.Authorize(context.Background(), p, identitymodel.ActionRecoveryStart, target), nil)
	hd := authorizationTarget(identitymodel.ResourceWallet, "a")
	p = authorizationProof(t, f, identitymodel.PrincipalOwner, identitymodel.DomainRecoveryCommand, "recovery.start.v1", hd)
	expect(t, a.Authorize(context.Background(), p, identitymodel.ActionRecoveryStart, hd), domaincore.ErrAuthorizationDenied)
}

type authorizationReadOnlyTx struct{ publicAuthenticationTx }

func (authorizationReadOnlyTx) Replay() storageports.ReplayRepository {
	panic("authorization used replay storage")
}

func (authorizationReadOnlyTx) Operations() storageports.OperationRepository {
	panic("authorization used operations")
}

func (authorizationReadOnlyTx) Idempotency() storageports.IdempotencyRepository {
	panic("authorization used idempotency")
}

func TestAPIAuthorizationReadsPublicIdentityOnlyAndConsumesNoProof(t *testing.T) {
	f, a := authorizationFixture(t, domaincore.RoleLocal, nil)
	p := authorizationProof(t, f, identitymodel.PrincipalOwner, identitymodel.DomainOwnerCommand, "instance.unseal.v1", authorizationTarget(identitymodel.ResourceInstance, ""))
	a.store = uowFunc(func(c context.Context, fn func(storageports.TxPorts) error) error {
		return f.store.WithinTransaction(c, func(tx storageports.TxPorts) error { return fn(authorizationReadOnlyTx{publicAuthenticationTx{tx}}) })
	})
	for i := 0; i < 3; i++ {
		expect(t, a.Authorize(context.Background(), p, identitymodel.ActionInstanceUnseal, p.Resource()), nil)
	}
	expect(t, f.store.WithinTransaction(context.Background(), func(tx storageports.TxPorts) error {
		h, e := tx.Replay().GetOwnerHead(tx.Context(), testInstance)
		if e != nil {
			return e
		}
		if h.Sequence != 1 || h.CommandHash != f.genesis {
			t.Fatal("authorization consumed Owner chain")
		}
		_, e = tx.Replay().Get(tx.Context(), identitymodel.ReplayRef{Subject: identitymodel.ReplaySubject{InstanceID: testInstance, Kind: identitymodel.PrincipalOwner, PrincipalID: string(testInstance), CredentialVersion: 1}, MessageID: p.ReplayProof().MessageID})
		expect(t, e, domaincore.ErrNotFound)
		return nil
	}), nil)
}
