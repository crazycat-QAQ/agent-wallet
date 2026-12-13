package identity

import (
	"context"
	"encoding/json"
	"os"
	"reflect"
	"testing"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/signing"
)

func TestMPCSharedDeviceSignaturesAndTampering(t *testing.T) {
	raw, err := os.ReadFile("../../../../protocol/testdata/mpc-envelope-v1/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var artifact struct {
		Vectors []struct {
			Name string `json:"name"`
			Key  int    `json:"key_index"`
			Wire string `json:"envelope_hex"`
		} `json:"vectors"`
	}
	if json.Unmarshal(raw, &artifact) != nil || len(artifact.Vectors) != 6 {
		t.Fatal("fixtures")
	}
	c, _ := canonicalcbor.NewMPCEnvelopeCodec()
	s, err := NewMPCEnvelopeSignatures(c)
	if err != nil {
		t.Fatal(err)
	}
	keys := vectors(t).Keys
	for _, v := range artifact.Vectors {
		t.Run(v.Name, func(t *testing.T) {
			e, err := c.DecodeMPCEnvelope(decodeHex(t, v.Wire))
			if err != nil {
				t.Fatal(err)
			}
			defer e.Destroy()
			pub := identitymodel.IdentityPublicKey(decodeHex(t, keys[v.Key].PublicKeyHex))
			ctx := context.Background()
			if err = s.VerifyMPCEnvelope(ctx, pub, e); err != nil {
				t.Fatal(err)
			}
			signed, err := s.SignMPCEnvelope(ctx, secret(t, decodeHex(t, keys[v.Key].SeedHex)), e.Header, e.PayloadBytes())
			if err != nil || signed.Signature != e.Signature {
				t.Fatal("independent signature mismatch", err)
			}
			defer signed.Destroy()
			for name, change := range map[string]func(*model.Header){
				"wallet": func(h *model.Header) { h.Scope.WalletID = "another" },
				"key":    func(h *model.Header) { h.Scope.KeyRef = "another" },
				"session": func(h *model.Header) {
					h.Scope.SessionID = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
				},
				"protocol":        func(h *model.Header) { h.Scope.ProtocolID = "mpc/other/v1" },
				"binding-hash":    func(h *model.Header) { h.Scope.WalletBindingHash[0] ^= 1 },
				"binding-version": func(h *model.Header) { h.Scope.WalletBindingVersion++ },
				"environment":     func(h *model.Header) { h.Scope.Environment = "other" },
				"sender":          func(h *model.Header) { h.Sender.InstanceID = "other" },
				"device":          func(h *model.Header) { h.Sender.DeviceID = "other" },
				"key-version":     func(h *model.Header) { h.Sender.CredentialVersion++ },
				"message":         func(h *model.Header) { h.MessageID = "other" },
				"round":           func(h *model.Header) { h.Round++ },
				"type":            func(h *model.Header) { h.MessageType = "other" },
				"broadcast":       func(h *model.Header) { h.Broadcast = !h.Broadcast },
				"time":            func(h *model.Header) { h.IssuedAt++; h.ExpiresAt++ },
			} {
				t.Run(name, func(t *testing.T) {
					changed := e
					change(&changed.Header)
					if s.VerifyMPCEnvelope(ctx, pub, changed) == nil {
						t.Fatal("tamper accepted")
					}
				})
			}
			if e.Header.Scope.Operation.Kind == model.Sign {
				for _, change := range []func(*model.OperationContext){func(o *model.OperationContext) { o.PlanHash[0] ^= 1 }, func(o *model.OperationContext) { o.RequestID = "other" }, func(o *model.OperationContext) { o.ActiveConfigID = "other" }, func(o *model.OperationContext) { o.RequestProofHash[0] ^= 1 }, func(o *model.OperationContext) { o.AuthorizationReceiptHash[0] ^= 1 }, func(o *model.OperationContext) {
					if o.AuthorizationKind == signing.AuthorizationAgent {
						o.AuthorizationKind = signing.AuthorizationOwnerRecovery
					} else {
						o.AuthorizationKind = signing.AuthorizationAgent
					}
				}} {
					changed := e
					change(&changed.Header.Scope.Operation)
					if s.VerifyMPCEnvelope(ctx, pub, changed) == nil {
						t.Fatal("operation substitution")
					}
				}
			}
			payload := e.PayloadBytes()
			payload[0] ^= 1
			changed, _ := model.NewEnvelope(e.Header, payload, e.Signature)
			defer changed.Destroy()
			if s.VerifyMPCEnvelope(ctx, pub, changed) == nil {
				t.Fatal("payload tamper")
			}
			changed = e
			changed.Signature[0] ^= 1
			if s.VerifyMPCEnvelope(ctx, pub, changed) == nil {
				t.Fatal("signature tamper")
			}
			canceled, cancel := context.WithCancel(ctx)
			cancel()
			out, err := s.SignMPCEnvelope(canceled, secret(t, decodeHex(t, keys[v.Key].SeedHex)), e.Header, e.PayloadBytes())
			if err == nil || !reflect.ValueOf(out).IsZero() {
				t.Fatal("cancelled signing published result")
			}
			out, err = s.SignMPCEnvelope(ctx, secret(t, decodeHex(t, keys[1-v.Key].SeedHex)), e.Header, e.PayloadBytes())
			if err == nil || !reflect.ValueOf(out).IsZero() {
				t.Fatal("wrong device signed")
			}
		})
	}
	var absent *canonicalcbor.MPCEnvelopeCodec
	if _, err = NewMPCEnvelopeSignatures(absent); err == nil {
		t.Fatal("typed nil accepted")
	}
}
