package mpcsession

import (
	"bytes"
	"encoding/gob"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/signing"
)

func testHeader() Header {
	return Header{Scope: Scope{ProtocolVersion: 1, ProtocolID: "mpc/taurus-cmp/v1", Environment: "test", WalletID: "wallet", KeyRef: "key", SessionID: strings.Repeat("a", 64), WalletBindingHash: identity.MessageDigest{1}, WalletBindingVersion: 1, ParticipantSet: [2]string{"a", "b"}, Operation: OperationContext{Kind: Sign, RequestID: "request", PlanHash: identity.MessageDigest{2}, ActiveConfigID: "config", AuthorizationKind: signing.AuthorizationAgent, RequestProofHash: identity.MessageDigest{3}, AuthorizationReceiptHash: identity.MessageDigest{4}}}, Sender: Sender{InstanceID: "local", DeviceID: "device", PartyID: "a", Role: core.RoleLocal, KeyID: identity.SigningKeyID{5}, CredentialVersion: 1}, MessageType: "round", MessageID: "message", PayloadHash: identity.MessageDigest{6}, IssuedAt: 1000, ExpiresAt: 2000}
}

func TestMPCOperationContextsAreClosed(t *testing.T) {
	sign := testHeader().Scope.Operation
	keygen := OperationContext{Kind: Keygen, WalletCreationID: "create", OwnerCommandHash: identity.MessageDigest{1}}
	refresh := OperationContext{Kind: Refresh, RefreshSessionID: strings.Repeat("b", 64), OldActiveConfigID: "config", OwnerCommandHash: identity.MessageDigest{2}}
	for _, c := range []OperationContext{sign, keygen, refresh} {
		if c.Validate() != nil {
			t.Fatal("valid operation rejected", c.Kind)
		}
	}
	for name, mutate := range map[string]func(*OperationContext){
		"missing-plan":          func(v *OperationContext) { v.PlanHash = identity.MessageDigest{} },
		"missing-proof":         func(v *OperationContext) { v.RequestProofHash = identity.MessageDigest{} },
		"missing-receipt":       func(v *OperationContext) { v.AuthorizationReceiptHash = identity.MessageDigest{} },
		"missing-request":       func(v *OperationContext) { v.RequestID = "" },
		"missing-config":        func(v *OperationContext) { v.ActiveConfigID = "" },
		"unknown-authorization": func(v *OperationContext) { v.AuthorizationKind = "owner" },
		"mixed-owner-command":   func(v *OperationContext) { v.OwnerCommandHash = identity.MessageDigest{1} },
		"keygen-disguise": func(v *OperationContext) {
			v.Kind = Keygen
			v.WalletCreationID = "create"
			v.OwnerCommandHash = identity.MessageDigest{1}
		},
		"unknown-operation": func(v *OperationContext) { v.Kind = "DERIVE" },
	} {
		t.Run(name, func(t *testing.T) {
			v := sign
			mutate(&v)
			if v.Validate() == nil {
				t.Fatal("invalid sign accepted")
			}
		})
	}
	for _, c := range []OperationContext{keygen, refresh} {
		v := c
		v.PlanHash = identity.MessageDigest{1}
		if v.Validate() == nil {
			t.Fatal("mixed branch")
		}
		v = c
		v.OwnerCommandHash = identity.MessageDigest{}
		if v.Validate() == nil {
			t.Fatal("missing owner commitment")
		}
		v = c
		v.AuthorizationKind = signing.AuthorizationOwnerRecovery
		if v.Validate() == nil {
			t.Fatal("owner recovery mixed into owner command")
		}
	}
}

func TestMPCHeaderBoundsAndTime(t *testing.T) {
	h := testHeader()
	if h.Validate() != nil || h.ValidateAt(h.IssuedAt) != nil {
		t.Fatal("valid header")
	}
	for _, at := range []identity.MessageTime{h.IssuedAt - 1, h.ExpiresAt} {
		if h.ValidateAt(at) == nil {
			t.Fatal("invalid window")
		}
	}
	for name, mutate := range map[string]func(*Header){
		"session":         func(h *Header) { h.Scope.SessionID = strings.Repeat("0", 64) },
		"session-case":    func(h *Header) { h.Scope.SessionID = strings.Repeat("A", 64) },
		"version":         func(h *Header) { h.Scope.ProtocolVersion = 2 },
		"protocol":        func(h *Header) { h.Scope.ProtocolID = "mpc//v1" },
		"environment":     func(h *Header) { h.Scope.Environment = "" },
		"participants":    func(h *Header) { h.Scope.ParticipantSet = [2]string{"b", "a"} },
		"sender-party":    func(h *Header) { h.Sender.PartyID = "c" },
		"sender-role":     func(h *Header) { h.Sender.Role = "coordinator" },
		"generation":      func(h *Header) { h.Sender.CredentialVersion = 0 },
		"binding-version": func(h *Header) { h.Scope.WalletBindingVersion = 0 },
		"payload":         func(h *Header) { h.PayloadBytes = MaxPayloadBytes + 1 },
		"round":           func(h *Header) { h.Round = MaxRound + 1 },
		"expiry":          func(h *Header) { h.ExpiresAt = h.IssuedAt + MaxMessageLifetimeMillis + 1 },
		"message":         func(h *Header) { h.MessageID = strings.Repeat("m", 129) },
	} {
		t.Run(name, func(t *testing.T) {
			v := h
			mutate(&v)
			if v.Validate() == nil {
				t.Fatal("invalid header accepted")
			}
		})
	}
}

func TestMPCEnvelopeOpaqueOwnershipAndRedaction(t *testing.T) {
	canary := []byte("MPC_OPAQUE_PAYLOAD_CANARY")
	h := testHeader()
	h.PayloadBytes = uint64(len(canary))
	e, err := NewEnvelope(h, canary, identity.MessageSignature{1})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Destroy()
	canary[0] = 'X'
	if e.PayloadBytes()[0] == 'X' {
		t.Fatal("caller alias")
	}
	got := e.PayloadBytes()
	got[0] = 'Y'
	if e.PayloadBytes()[0] == 'Y' {
		t.Fatal("accessor alias")
	}
	var logs bytes.Buffer
	slog.New(slog.NewJSONHandler(&logs, nil)).Info("message", "envelope", e)
	for _, format := range []string{"%v", "%+v", "%#v", "%x", "%q"} {
		logs.WriteString(fmt.Sprintf(format, e))
	}
	if strings.Contains(logs.String(), "OPAQUE_PAYLOAD") {
		t.Fatal("payload leaked")
	}
	if _, err = json.Marshal(e); err == nil {
		t.Fatal("JSON allowed")
	}
	if err = gob.NewEncoder(&logs).Encode(e); err == nil {
		t.Fatal("gob allowed")
	}
	if _, err = e.MarshalBinary(); err == nil {
		t.Fatal("generic binary allowed")
	}
	if _, err = e.MarshalText(); err == nil {
		t.Fatal("generic text allowed")
	}
	clone, err := e.Clone()
	if err != nil {
		t.Fatal(err)
	}
	defer clone.Destroy()
	owned := e.payload
	e.Destroy()
	if !bytes.Equal(owned, make([]byte, len(owned))) || e.Validate() == nil || clone.Validate() != nil || clone.PayloadBytes()[0] != 'M' {
		t.Fatal("destroy/clone ownership")
	}
}
