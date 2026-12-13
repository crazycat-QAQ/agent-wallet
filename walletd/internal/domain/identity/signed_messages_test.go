package identity_test

import (
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"strings"
	"testing"
)

func signingHeaderFixture(d identitymodel.MessageDomain) identitymodel.MessageHeader {
	return identitymodel.MessageHeader{
		APIVersion: 1, Domain: d, Environment: "test", Algorithm: identitymodel.AlgorithmEd25519,
		Resource: identitymodel.MessageResource{Kind: identitymodel.ResourceWallet, InstanceID: "instance-a", WalletID: "wallet-a"},
		KeyID:    identitymodel.SigningKeyID{1}, CredentialVersion: 1, BodyType: "wallet.read.v1", BodyHash: identitymodel.MessageDigest{2},
	}
}

func agentMessageFixture() identitymodel.AgentRequest {
	return identitymodel.AgentRequest{Header: signingHeaderFixture(identitymodel.DomainAgentRequest), AgentID: "agent-a",
		Replay:  identitymodel.SessionReplay{MessageID: "msg-1", SessionID: "session-a", Sequence: 1, IssuedAt: 1700000000000, Expiry: 1700000060000},
		Request: identitymodel.RequestBinding{RequestID: "request-1", IdempotencyKey: "retry-1"}}
}

func ownerMessageFixture() identitymodel.OwnerCommand {
	a := agentMessageFixture()
	return identitymodel.OwnerCommand{Header: signingHeaderFixture(identitymodel.DomainOwnerCommand), MessageID: "owner-msg", Request: a.Request,
		CommandSequence: 1, IssuedAt: a.Replay.IssuedAt, Expiry: a.Replay.Expiry}
}

func TestSignedMessageDomainsAndScopes(t *testing.T) {
	a, o := agentMessageFixture(), ownerMessageFixture()
	p := identitymodel.PeerEnvelope{Header: signingHeaderFixture(identitymodel.DomainPeerEnvelope), SenderInstanceID: "instance-b", SenderDeviceID: "device-b", SenderRole: domaincore.RolePolicy, Replay: a.Replay, Request: a.Request}
	r := identitymodel.RecoveryCommand(o)
	r.Header.Domain = identitymodel.DomainRecoveryCommand
	sig := identitymodel.MessageSignature{1} // A shape fixture, not a verified signature.
	for _, v := range []interface{ Validate() error }{a, o, p, r,
		identitymodel.SignedAgentRequest{Message: a, Signature: sig}, identitymodel.SignedOwnerCommand{Message: o, Signature: sig},
		identitymodel.SignedRecoveryCommand{Message: r, Signature: sig}, identitymodel.SignedPeerEnvelope{Message: p, Signature: sig}} {
		if err := v.Validate(); err != nil {
			t.Fatal(err)
		}
	}
	for _, v := range []interface{ Validate() error }{identitymodel.SignedAgentRequest{Message: a}, identitymodel.SignedOwnerCommand{Message: o}, identitymodel.SignedRecoveryCommand{Message: r}, identitymodel.SignedPeerEnvelope{Message: p}} {
		if err := v.Validate(); err == nil {
			t.Fatal("empty signature admitted")
		}
	}
	domains := []identitymodel.MessageDomain{identitymodel.DomainAgentRequest, identitymodel.DomainOwnerCommand, identitymodel.DomainPeerEnvelope, identitymodel.DomainRecoveryCommand, identitymodel.DomainAuditEvent, identitymodel.DomainPolicyManifest}
	seen := make(map[identitymodel.MessageDomain]bool)
	for _, d := range domains {
		if seen[d] {
			t.Fatal("signature domains overlap")
		}
		seen[d] = true
		for _, test := range []struct {
			expected identitymodel.MessageDomain
			validate func(identitymodel.MessageDomain) error
		}{
			{identitymodel.DomainAgentRequest, func(d identitymodel.MessageDomain) error { v := a; v.Header.Domain = d; return v.Validate() }},
			{identitymodel.DomainOwnerCommand, func(d identitymodel.MessageDomain) error { v := o; v.Header.Domain = d; return v.Validate() }},
			{identitymodel.DomainPeerEnvelope, func(d identitymodel.MessageDomain) error { v := p; v.Header.Domain = d; return v.Validate() }},
			{identitymodel.DomainRecoveryCommand, func(d identitymodel.MessageDomain) error { v := r; v.Header.Domain = d; return v.Validate() }},
		} {
			if (test.validate(d) == nil) != (d == test.expected) {
				t.Fatalf("domain interchange: %s into %s", d, test.expected)
			}
		}
	}
	o.Header.Resource = identitymodel.MessageResource{Kind: identitymodel.ResourceInstance, InstanceID: "instance-a"}
	p.Header.Resource = o.Header.Resource
	if o.Validate() != nil || p.Validate() != nil {
		t.Fatal("instance scope rejected")
	}
	a.Header.Resource = o.Header.Resource
	if a.Validate() != domaincore.ErrScopeMismatch {
		t.Fatal("wallet-scoped Agent admitted at instance scope")
	}
	o.Header.Resource.WalletID = "invented-wallet"
	if o.Validate() != domaincore.ErrScopeMismatch {
		t.Fatal("instance scope accepted wallet identity")
	}
	p.SenderInstanceID = p.Header.Resource.InstanceID
	if p.Validate() == nil {
		t.Fatal("peer sender equals recipient")
	}
	p.SenderInstanceID, p.SenderRole = "instance-b", "unknown"
	if p.Validate() == nil {
		t.Fatal("unknown peer role")
	}
}

func TestMessageValidationRejectsMalformedBindings(t *testing.T) {
	cases := map[string]func(*identitymodel.AgentRequest){
		"version":     func(v *identitymodel.AgentRequest) { v.Header.APIVersion = 2 },
		"domain":      func(v *identitymodel.AgentRequest) { v.Header.Domain = "agent-wallet/agent-request/v2" },
		"environment": func(v *identitymodel.AgentRequest) { v.Header.Environment = " test" },
		"environment-long": func(v *identitymodel.AgentRequest) {
			v.Header.Environment = strings.Repeat("a", domaincore.MaxEnvironmentBytes+1)
		},
		"algorithm":       func(v *identitymodel.AgentRequest) { v.Header.Algorithm = "Ed25519" },
		"empty-key":       func(v *identitymodel.AgentRequest) { v.Header.KeyID = identitymodel.SigningKeyID{} },
		"empty-body-hash": func(v *identitymodel.AgentRequest) { v.Header.BodyHash = identitymodel.MessageDigest{} },
		"credential-zero": func(v *identitymodel.AgentRequest) { v.Header.CredentialVersion = 0 },
		"credential-overflow": func(v *identitymodel.AgentRequest) {
			v.Header.CredentialVersion = domaincore.StateVersion(domaincore.MaxVersion + 1)
		},
		"resource-kind":     func(v *identitymodel.AgentRequest) { v.Header.Resource.Kind = "other" },
		"instance-id":       func(v *identitymodel.AgentRequest) { v.Header.Resource.InstanceID = "" },
		"wallet-id":         func(v *identitymodel.AgentRequest) { v.Header.Resource.WalletID = "" },
		"agent-id":          func(v *identitymodel.AgentRequest) { v.AgentID = "agent/other" },
		"message-id":        func(v *identitymodel.AgentRequest) { v.Replay.MessageID = "\x00" },
		"session-id":        func(v *identitymodel.AgentRequest) { v.Replay.SessionID = "" },
		"sequence-zero":     func(v *identitymodel.AgentRequest) { v.Replay.Sequence = 0 },
		"sequence-overflow": func(v *identitymodel.AgentRequest) { v.Replay.Sequence = domaincore.MaxVersion + 1 },
		"issued-zero":       func(v *identitymodel.AgentRequest) { v.Replay.IssuedAt = 0 },
		"expiry-equal":      func(v *identitymodel.AgentRequest) { v.Replay.Expiry = v.Replay.IssuedAt },
		"expiry-before":     func(v *identitymodel.AgentRequest) { v.Replay.Expiry = v.Replay.IssuedAt - 1 },
		"expiry-overflow":   func(v *identitymodel.AgentRequest) { v.Replay.Expiry = identitymodel.MaxMessageTime + 1 },
		"request-id":        func(v *identitymodel.AgentRequest) { v.Request.RequestID = "" },
		"idempotency":       func(v *identitymodel.AgentRequest) { v.Request.IdempotencyKey = "" },
		"idempotency-long": func(v *identitymodel.AgentRequest) {
			v.Request.IdempotencyKey = strings.Repeat("a", domaincore.MaxIdempotencyKeyBytes+1)
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			v := agentMessageFixture()
			mutate(&v)
			if v.Validate() == nil {
				t.Fatal("malformed binding admitted")
			}
		})
	}
	for _, invalid := range []identitymodel.BodyType{"", "wallet.read", ".v1", "wallet..read.v1", "Wallet.read.v1", "wallet/read/v1", "wallet.read.v2", "wallet.read.v1 ", "钱包.v1", identitymodel.BodyType(strings.Repeat("a", 94) + ".v1")} {
		v := agentMessageFixture()
		v.Header.BodyType = invalid
		if v.Validate() == nil {
			t.Fatalf("malformed body type admitted: %q", invalid)
		}
	}
	// This does not authorize or register a future schema. Registration is a
	// handler responsibility; this step defines the bounded label grammar.
	if !identitymodel.BodyType("future.operation.v1").Valid() {
		t.Fatal("schema label grammar")
	}
	v := agentMessageFixture()
	v.Replay.Sequence = domaincore.MaxVersion
	v.Header.CredentialVersion = domaincore.StateVersion(domaincore.MaxVersion)
	v.Replay.IssuedAt, v.Replay.Expiry = identitymodel.MaxMessageTime-1, identitymodel.MaxMessageTime
	v.AgentID = strings.Repeat("a", domaincore.MaxIdentifierBytes)
	v.Header.Environment = strings.Repeat("a", domaincore.MaxEnvironmentBytes)
	v.Header.BodyType = identitymodel.BodyType(strings.Repeat("a", identitymodel.MaxBodyTypeBytes-3) + ".v1")
	v.Request.IdempotencyKey = strings.Repeat("a", domaincore.MaxIdempotencyKeyBytes)
	if v.Validate() != nil {
		t.Fatal("valid upper bounds rejected")
	}
}

func TestOwnerCommandChainShape(t *testing.T) {
	for _, tc := range []struct {
		seq  uint64
		hash identitymodel.MessageDigest
		ok   bool
	}{
		{1, identitymodel.MessageDigest{}, true}, {1, identitymodel.MessageDigest{1}, false},
		{2, identitymodel.MessageDigest{}, false}, {2, identitymodel.MessageDigest{1}, true},
		{0, identitymodel.MessageDigest{}, false}, {domaincore.MaxVersion, identitymodel.MessageDigest{1}, true},
		{domaincore.MaxVersion + 1, identitymodel.MessageDigest{1}, false},
	} {
		v := ownerMessageFixture()
		v.CommandSequence, v.PreviousCommandHash = tc.seq, tc.hash
		if (v.Validate() == nil) != tc.ok {
			t.Fatalf("sequence %d: unexpected chain shape result", tc.seq)
		}
		r := identitymodel.RecoveryCommand(v)
		r.Header.Domain = identitymodel.DomainRecoveryCommand
		if (r.Validate() == nil) != tc.ok {
			t.Fatalf("recovery sequence %d", tc.seq)
		}
	}
}
