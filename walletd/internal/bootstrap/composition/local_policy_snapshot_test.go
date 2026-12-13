//go:build linux || darwin

package composition

import (
	"context"
	"testing"

	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	crypt "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/auth"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/policy"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

type countedLocalPolicies struct {
	protocol.PolicyManifestSignatures
	checks int
}

func (v *countedLocalPolicies) VerifyPolicyManifest(ctx context.Context, owner identity.IdentityPublicKey, signed policy.SignedManifest) error {
	v.checks++
	return v.PolicyManifestSignatures.VerifyPolicyManifest(ctx, owner, signed)
}

func TestLocalAgentPolicyVerifiedOncePerSnapshot(t *testing.T) {
	f := newManagementFixture(t)
	ctx := context.Background()
	active := f.active(t)
	ref := core.WalletRef{InstanceID: f.cfg.cfg.InstanceID, WalletID: active.Wallet.WalletID}
	codec, err := canonical.NewPolicyManifestCodec()
	if err != nil {
		t.Fatal(err)
	}
	ps, err := crypt.NewPolicySignatures(codec)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := crypt.New(f.id)
	if err != nil {
		t.Fatal(err)
	}
	count := &countedLocalPolicies{PolicyManifestSignatures: ps}
	a, err := auth.NewAuthenticators(f.s, f.id, sig, auth.AuthenticationOptions{InstanceID: ref.InstanceID, NodeRole: core.RoleLocal, LocalPolicySignatures: count})
	if err != nil {
		t.Fatal(err)
	}
	b := f.body(identity.ActionWalletRead, "read-policy-snapshot", nil)
	b.Wallet = ref.WalletID
	p, err := a.VerifyAgentRequest(ctx, f.agentRead(t, b))
	if err != nil {
		t.Fatal(err)
	}
	next := f.nextPolicy(t, ref)
	check := func(want uint64) {
		t.Helper()
		count.checks = 0
		err := f.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
			fields, err := a.CurrentLocalAgentPolicy(tx.Context(), tx, p, ref)
			if err == nil && (fields.Scope.Wallet != ref || uint64(fields.PolicyVersion) != want) {
				t.Errorf("unexpected policy version %d, want %d", fields.PolicyVersion, want)
			}
			return err
		})
		if err != nil || count.checks != 1 {
			t.Fatalf("checks=%d, err=%v", count.checks, err)
		}
	}
	check(uint64(next.PolicyVersion) - 1)
	next.Rules.TransactionCount++
	if _, err = f.n.management.WritePolicy(ctx, f.policyRequest(t, next, "update-policy-snapshot", 0), identity.ActionPolicyWrite); err != nil {
		t.Fatal(err)
	}
	check(uint64(next.PolicyVersion))
}
