//go:build linux || darwin

package composition

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	api "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/api/local"
	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	address "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/address"
	chain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/management"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"net/http/httptest"
	"testing"
	"time"
)

func (f *managementFixture) agentProof(t *testing.T, action identity.APIAction, op string, ref core.WalletRef, h identity.MessageDigest) identity.SignedAgentRequest {
	t.Helper()
	key := f.agentKey()
	defer clear(key)
	rule, _ := action.Permission()
	now := time.Now()
	m := identity.AgentRequest{Header: identity.MessageHeader{APIVersion: 1, Domain: identity.DomainAgentRequest, Environment: f.cfg.cfg.Environment, Resource: identity.MessageResource{Kind: identity.ResourceWallet, InstanceID: ref.InstanceID, WalletID: ref.WalletID}, Algorithm: identity.AlgorithmEd25519, KeyID: identity.IdentityKeyID(identity.IdentityPublicKey(key[32:])), CredentialVersion: 1, BodyType: rule.BodyType, BodyHash: h}, AgentID: "management-agent", Replay: identity.SessionReplay{MessageID: "proof-" + op, SessionID: "session-" + op, Sequence: 1, IssuedAt: identity.MessageTime(now.Add(-time.Second).UnixMilli()), Expiry: identity.MessageTime(now.Add(10 * time.Minute).UnixMilli())}, Request: identity.RequestBinding{RequestID: op, IdempotencyKey: op}}
	hash, e := f.id.HashAgentRequest(m)
	if e != nil {
		t.Fatal(e)
	}
	return identity.SignedAgentRequest{Message: m, Signature: identity.MessageSignature(ed25519.Sign(key, hash[:]))}
}
func (f *managementFixture) unlock(t *testing.T, v *model.WalletView) {
	t.Helper()
	b := f.body(identity.ActionWalletUnlock, "api-unlock", v)
	b.InputID = "agent-api-input-000000000000000001"
	if _, e := f.n.management.Unlock(context.Background(), f.request(t, b), model.Input{Password: f.password}); e != nil {
		t.Fatal(e)
	}
}
func TestAgentDerivationAPIUsesRealLeaseAndAtomicReplay(t *testing.T) {
	f := newManagementFixture(t)
	active := f.active(t)
	ref := core.WalletRef{InstanceID: f.cfg.cfg.InstanceID, WalletID: active.Wallet.WalletID}
	selection := chain.Selection{Chain: chain.Ref{Namespace: evm.Namespace, Reference: "1"}, Profile: evm.Descriptor().Ref}
	c, _ := canonical.NewAddressDerivationCodec()
	b := address.DeriveBody{Environment: f.cfg.cfg.Environment, Wallet: ref, Selection: selection, OperationID: "derive-first"}
	h, _ := c.HashDerivation(b)
	proof := f.agentProof(t, identity.ActionAddressDerive, string(b.OperationID), ref, h)
	if _, e := f.n.management.Derive(context.Background(), b, proof); e == nil {
		t.Fatal("derived without Owner lease")
	}
	f.unlock(t, active.Wallet)
	// This wallet's signed policy lists Ethereum only. A valid EVM profile
	// and the address.derive scope alone do not authorize another network.
	other := b
	other.Selection.Chain.Reference = "8453"
	other.OperationID = "derive-other-network"
	otherHash, err := c.HashDerivation(other)
	if err != nil {
		t.Fatal(err)
	}
	otherProof := f.agentProof(t, identity.ActionAddressDerive, string(other.OperationID), ref, otherHash)
	if _, err := f.n.management.Derive(context.Background(), other, otherProof); !errors.Is(err, core.ErrAuthorizationDenied) {
		t.Fatalf("expected policy rejection on an unlisted network, got %v", err)
	}
	pc, _ := canonical.NewPolicyManifestCodec()
	routes, e := api.NewManagementRoutes(f.n.management, f.c, f.id, pc)
	if e != nil {
		t.Fatal(e)
	}
	routes, e = api.NewDerivationRoutes(routes, f.n.management, c, f.id)
	if e != nil {
		t.Fatal(e)
	}
	raw, _ := c.EncodeDerivation(b)
	p, _ := f.id.EncodeSignedAgentRequest(proof)
	payload, _ := json.Marshal(struct {
		Body  []byte `json:"body"`
		Proof []byte `json:"proof"`
	}{raw, p})
	call := func() address.DeriveResult {
		t.Helper()
		r := httptest.NewRequest("POST", "/v1/wallets/"+string(ref.WalletID)+"/addresses:derive", bytes.NewReader(payload))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		routes.Agent.ServeHTTP(w, r)
		if w.Code != 200 {
			t.Fatal("derive API", w.Code, w.Body.String())
		}
		var out address.DeriveResult
		if e := json.Unmarshal(w.Body.Bytes(), &out); e != nil {
			t.Fatal(e)
		}
		if bytes.Contains(w.Body.Bytes(), []byte("root")) || bytes.Contains(w.Body.Bytes(), []byte("lease")) {
			t.Fatal("private API output")
		}
		return out
	}
	first := call()
	again := call()
	if first != again || first.Index != 0 || first.Address == "" {
		t.Fatal("unstable allocation")
	}
	b.OperationID = "derive-second"
	h, _ = c.HashDerivation(b)
	proof = f.agentProof(t, identity.ActionAddressDerive, string(b.OperationID), ref, h)
	proof.Signature[0] ^= 1
	if _, e = f.n.management.Derive(context.Background(), b, proof); e == nil {
		t.Fatal("invalid proof allocated address")
	}
	proof.Signature[0] ^= 1
	second, e := f.n.management.Derive(context.Background(), b, proof)
	if e != nil || second.Index != 1 {
		t.Fatal("failed proof consumed cursor", e)
	}
	if e = f.s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
		op, e := tx.Operations().Get(tx.Context(), core.OperationRef{Scope: core.OperationScope{InstanceID: ref.InstanceID, WalletID: ref.WalletID}, OperationID: b.OperationID})
		if e != nil {
			return e
		}
		if op.State != core.OperationSucceeded {
			t.Fatal("address lacks committed authenticated operation")
		}
		return nil
	}); e != nil {
		t.Fatal(e)
	}
	b.Wallet.WalletID = "other-wallet"
	if _, e = f.n.management.Derive(context.Background(), b, proof); e == nil {
		t.Fatal("cross-wallet derive")
	}
	lock := f.body(identity.ActionWalletLock, "api-lock", active.Wallet)
	if _, e = f.n.management.Lock(context.Background(), f.request(t, lock)); e != nil {
		t.Fatal(e)
	}
	b.Wallet = ref
	if _, e = f.n.management.Derive(context.Background(), b, proof); e == nil {
		t.Fatal("old request revived locked lease")
	}
}
