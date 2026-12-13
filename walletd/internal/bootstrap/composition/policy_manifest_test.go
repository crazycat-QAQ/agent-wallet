package composition

import (
	"context"
	policyapp "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/policy"
	policymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/policy"
	"testing"
)

func TestFixedPolicyManifestVerifierRequiresTrustedState(t *testing.T) {
	v, err := newPolicyManifestVerifier()
	if err != nil || v == nil {
		t.Fatal(err)
	}
	if result, err := v.Verify(context.Background(), policymodel.SignedManifest{}, policyapp.Authority{}); err == nil || result != (policyapp.Verification{}) {
		t.Fatal("empty trust state accepted", err)
	}
}

func TestFixedAgentBindingParticipantRequiresTransaction(t *testing.T) {
	bindings, err := newPolicyAgentBindings()
	if err != nil || bindings == nil {
		t.Fatal(err)
	}
	if p, err := bindings.Prepare(context.Background(), nil, policyapp.BindingAuthority{}, policyapp.BindingRequest{}); err == nil || p != nil {
		t.Fatal("unscoped binding preparation accepted", err)
	}
}
