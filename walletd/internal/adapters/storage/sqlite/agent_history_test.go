//go:build linux || darwin

package sqlite

import (
	"context"
	"reflect"
	"testing"

	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	ports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

func TestAgentHistoryQueriesPreserveRevokedSubjectsAndWalletScope(t *testing.T) {
	opts := storeOptions(t)
	s := openStore(t, opts)
	seedSecretParents(t, s)
	createCredentialFixtures(t, s)
	_, _, first := credentialFixtures()
	var escaped ports.IdentityRepository
	checkError(t, s.WithinTransaction(context.Background(), func(tx ports.TxPorts) error {
		c := tx.Context()
		r := tx.Identity()
		escaped = r
		for _, read := range []func() (identity.AgentCredential, error){func() (identity.AgentCredential, error) { return r.GetLatestAgentBinding(c, first.Ref.Wallet) }, func() (identity.AgentCredential, error) {
			return r.GetLatestAgent(c, first.Ref.Wallet, first.Ref.AgentID)
		}, func() (identity.AgentCredential, error) {
			return r.GetLatestAgentForKey(c, first.Ref.Wallet, first.Ref.AgentID, first.Key)
		}} {
			got, e := read()
			checkError(t, e, nil)
			if !reflect.DeepEqual(got, first) {
				t.Fatal("history mismatch")
			}
			got.Scopes[0] = "other"
		}
		retired := first.Clone()
		retired.Status = identity.CredentialRevoked
		retired.Version++
		if e := r.CompareAndSetAgent(c, first.Version, retired); e != nil {
			return e
		}
		second := first.Clone()
		second.Ref.AgentID = "agent-2"
		second.BindingVersion = 2
		second.Key = credentialKeyFixture(27)
		if e := r.CreateAgent(c, second); e != nil {
			return e
		}
		got, e := r.GetLatestAgentBinding(c, first.Ref.Wallet)
		checkError(t, e, nil)
		if !reflect.DeepEqual(got, second) {
			t.Fatal("global binding reset")
		}
		got, e = r.GetLatestAgent(c, first.Ref.Wallet, first.Ref.AgentID)
		checkError(t, e, nil)
		if !reflect.DeepEqual(got, retired) {
			t.Fatal("revoked subject history lost")
		}
		got, e = r.GetLatestAgentForKey(c, first.Ref.Wallet, first.Ref.AgentID, first.Key)
		checkError(t, e, nil)
		if !reflect.DeepEqual(got, retired) {
			t.Fatal("revoked key history lost")
		}
		for _, read := range []func() (identity.AgentCredential, error){func() (identity.AgentCredential, error) { return r.GetLatestAgent(c, first.Ref.Wallet, "unknown") }, func() (identity.AgentCredential, error) {
			return r.GetLatestAgentForKey(c, first.Ref.Wallet, first.Ref.AgentID, second.Key)
		}, func() (identity.AgentCredential, error) {
			return r.GetLatestAgentBinding(c, core.WalletRef{InstanceID: first.Ref.Wallet.InstanceID, WalletID: "wallet-2"})
		}} {
			got, e := read()
			checkError(t, e, core.ErrNotFound)
			if !reflect.DeepEqual(got, identity.AgentCredential{}) {
				t.Fatal("partial history result")
			}
		}
		return nil
	}), nil)
	_, err := escaped.GetLatestAgentBinding(context.Background(), first.Ref.Wallet)
	checkError(t, err, core.ErrTransactionClosed)
	checkError(t, s.Close(context.Background()), nil)
	s = openStore(t, opts)
	checkError(t, s.WithinTransaction(context.Background(), func(tx ports.TxPorts) error {
		_, e := tx.Identity().GetLatestAgentForKey(tx.Context(), first.Ref.Wallet, first.Ref.AgentID, first.Key)
		return e
	}), nil)
}
