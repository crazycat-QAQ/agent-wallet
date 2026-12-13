package management

import (
	"context"
	"errors"
	"testing"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/replacement"
)

func TestVariantRowChecksOriginalAgentAgainstPageCredential(t *testing.T) {
	// Use a nil store to ensure the local per-row check never reloads the
	// current Agent. The page loader has already verified its binding.
	var a identity.AgentCredential
	a.Ref.Wallet = core.WalletRef{InstanceID: "local", WalletID: "W1"}
	a.Ref.AgentID, a.Ref.CredentialVersion, a.BindingVersion = "K1", 2, 3
	a.Key.KeyID[0] = 7
	var r replacement.Record
	r.Ref.Wallet = a.Ref.Wallet
	proof := &identity.SignedAgentRequest{}
	proof.Message.AgentID = a.Ref.AgentID
	proof.Message.Header.KeyID = a.Key.KeyID
	proof.Message.Header.CredentialVersion = 2
	r.Request.Proof.Agent = proof
	var s Service
	check := func(want error) {
		t.Helper()
		if err := s.checkVariantAgent(context.Background(), nil, r, a); !errors.Is(err, want) {
			t.Fatalf("got %v, want %v", err, want)
		}
	}
	check(nil)
	r.Ref.Wallet.WalletID = "W2"
	check(core.ErrAuthorizationDenied)
	r.Ref.Wallet = a.Ref.Wallet
	proof.Message.Header.KeyID[0]++
	check(core.ErrAuthorizationDenied)
	proof.Message.Header.KeyID = a.Key.KeyID
	proof.Message.Header.CredentialVersion--
	check(core.ErrAuthorizationDenied)
	proof.Message.Header.CredentialVersion = 2
	proof.Message.AgentID = "K2"
	check(core.ErrAuthorizationDenied)
	r.Request.Proof.Agent = nil
	check(core.ErrAuthorizationDenied)
}
