package pairing

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	base "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	p "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/policy"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
)

func signFixture(t *testing.T) (m.Descriptor, p.SignedRecord) {
	t.Helper()
	device := func(id string, role core.NodeRole, k byte) base.Device {
		pub := identity.IdentityPublicKey{k}
		return base.Device{Instance: core.InstanceID(id), DeviceID: id + "-device", Role: role, Key: identity.CredentialKey{PublicKey: pub, KeyID: identity.IdentityKeyID(pub)}, CredentialVersion: 1}
	}
	active := m.Descriptor{
		Scope: m.Scope{
			ProtocolVersion: m.ProtocolVersionV1, ProtocolID: base.ProtocolCMP, Environment: "test", WalletID: "wallet", KeyRef: "key",
			SessionID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", WalletBindingHash: identity.MessageDigest{1}, WalletBindingVersion: 4,
			ParticipantSet: [2]string{"a", "b"},
			Operation:      m.OperationContext{Kind: m.Keygen, WalletCreationID: "create", OwnerCommandHash: identity.MessageDigest{2}},
		},
		Local:       m.Participant{Device: device("local", core.RoleLocal, 1), PartyID: "a"},
		Policy:      m.Participant{Device: device("policy", core.RolePolicy, 2), PartyID: "b"},
		Coordinator: "local", CreatedAt: 1_000, ExpiresAt: 20_000,
	}
	now := time.Now().UTC().Truncate(time.Millisecond)
	addr, e := evm.ParseCanonicalAddress("0x1111111111111111111111111111111111111111")
	if e != nil {
		t.Fatal(e)
	}
	value, e := evm.ParseUint256("1")
	if e != nil {
		t.Fatal(e)
	}
	agentKey := identity.IdentityPublicKey{4}
	walletRef := core.WalletRef{InstanceID: "policy", WalletID: "wallet"}
	selection := chain.Selection{Chain: chain.Ref{Namespace: evm.Namespace, Reference: "1"}, Profile: evm.Descriptor().Ref}
	entry := quota.Entry{
		Ref: job.JobRef{Environment: "test", Wallet: walletRef, RequestID: "request-1"}, ID: "request-1",
		Plan: job.PlanCommitment{SchemaVersion: evm.PlanVersion, Hash: chain.PlanHash{9}, Binding: chain.PlanBinding{
			Selection: selection, Wallet: walletRef, AddressID: "addr-1", KeyRef: "key", BackendID: wallet.MPCBackendID,
			DerivationScheme: evm.DerivationScheme, DerivationPath: "m/0/7", RootIdentityHash: [32]byte{8},
		}},
		PolicyVersion: 2, PolicyHash: policy.ManifestHash{3}, ProofHash: [32]byte{5},
		EVM:   evm.PolicyUsage{Operation: evm.NativeTransfer, Accounting: evm.TransferAccounting, NativeMetadata: evm.PolicyAssetMetadata{Decimals: 18, Version: 1}, NativeValue: value, MaximumGasCost: value},
		Slot:  quota.Slot{Account: evm.NonceAccount{InstanceID: "policy", Environment: "test", Chain: selection.Chain, Address: addr}, Nonce: 7, Generation: 1},
		State: quota.Reserved, Version: 1, CreatedAt: now, UpdatedAt: now, ValidUntil: now.Add(time.Minute),
	}
	grant := SignAuthorization{
		Entry: entry, Config: identity.MessageDigest{6}, Binding: 4,
		Agent:           policy.AgentBinding{AgentID: "agent", Key: identity.CredentialKey{PublicKey: agentKey, KeyID: identity.IdentityKeyID(agentKey)}, CredentialVersion: 1, BindingVersion: 1, Status: identity.CredentialActive, Scopes: []string{"transaction.confirm"}},
		IntentProofHash: [32]byte{7},
	}
	payload, e := json.Marshal(grant)
	if e != nil {
		t.Fatal(e)
	}
	receipt := p.SignedRecord{Body: p.Record{
		Instance: "policy", Environment: "test", PairingID: "abababababababababababababababababababababababababababababababab",
		Kind: p.SpendAuthorization, ID: "request-1", Version: 1, State: "RESERVED", Payload: payload, SourceHash: identity.MessageDigest{4}, UpdatedAt: identity.MessageTime(now.UnixMilli()),
	}, Proof: identity.SignedPeerEnvelope{Message: identity.PeerEnvelope{Header: identity.MessageHeader{BodyHash: identity.MessageDigest{11}}}}}
	return active, receipt
}

func TestSignDescriptorRebuildsStableSession(t *testing.T) {
	active, receipt := signFixture(t)
	first, e := signDescriptor(active, receipt)
	if e != nil {
		t.Fatal(e)
	}
	second, e := signDescriptor(active, receipt)
	if e != nil || second != first || first.Scope.SessionID == active.Scope.SessionID || first.Scope.Operation.Kind != m.Sign {
		t.Fatal(e, first.Scope.SessionID)
	}
	if first.Scope.Operation.RequestID != "request-1" || first.Scope.Operation.PlanHash != (identity.MessageDigest{9}) || first.Scope.Operation.ActiveConfigID == "" || first.Scope.Operation.RequestProofHash != (identity.MessageDigest{5}) || first.Scope.Operation.AuthorizationReceiptHash != (identity.MessageDigest{11}) {
		t.Fatalf("%+v", first.Scope.Operation)
	}
	if first.ExpiresAt <= first.CreatedAt || first.ExpiresAt-first.CreatedAt > m.MaxSessionLifetimeMillis {
		t.Fatal(first.CreatedAt, first.ExpiresAt)
	}
	again := receipt
	again.Proof.Message.Header.BodyHash[0] ^= 1
	other, e := signDescriptor(active, again)
	if e != nil || other.Scope.SessionID == first.Scope.SessionID {
		t.Fatal("receipt digest did not move the session", e)
	}
	for name, change := range map[string]func(*SignAuthorization){
		"wallet": func(g *SignAuthorization) {
			g.Entry.Ref.Wallet.WalletID = "other"
			g.Entry.Plan.Binding.Wallet.WalletID = "other"
		},
		"key":     func(g *SignAuthorization) { g.Entry.Plan.Binding.KeyRef = "other" },
		"binding": func(g *SignAuthorization) { g.Binding++ },
		"config":  func(g *SignAuthorization) { g.Config = identity.MessageDigest{} },
		"request": func(g *SignAuthorization) { g.Entry.Ref.RequestID = "other-request" },
		"nonce":   func(g *SignAuthorization) { g.Entry.Slot.Nonce = ^uint64(0) },
		"plan":    func(g *SignAuthorization) { g.Entry.Plan.Hash = chain.PlanHash{} },
		"proof":   func(g *SignAuthorization) { g.Entry.ProofHash = [32]byte{} },
	} {
		active, receipt = signFixture(t)
		var grant SignAuthorization
		if json.Unmarshal(receipt.Body.Payload, &grant) != nil {
			t.Fatal(name)
		}
		change(&grant)
		receipt.Body.Payload, _ = json.Marshal(grant)
		if _, e = signDescriptor(active, receipt); e == nil {
			t.Fatal("accepted", name)
		}
	}
}
