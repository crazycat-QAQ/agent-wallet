package canonicalcbor

import (
	"bytes"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"reflect"
	"testing"
)

type messageCase struct {
	name   string
	wire   any
	fields map[uint64]any
	want   any
	zero   any
	decode func([]byte) (any, error)
}

func headerFixture(d identitymodel.MessageDomain) identitymodel.MessageHeader {
	return identitymodel.MessageHeader{APIVersion: 1, Domain: d, Environment: "test", Resource: identitymodel.MessageResource{Kind: identitymodel.ResourceWallet, InstanceID: "instance-a", WalletID: "wallet-a"}, Algorithm: identitymodel.AlgorithmEd25519, KeyID: identitymodel.SigningKeyID{1}, CredentialVersion: 2, BodyType: "wallet.read.v1", BodyHash: identitymodel.MessageDigest{2}}
}

// These independent integer-key maps freeze the field-number contract. Dynamic
// maps are test fixtures only; production conversion accepts explicit types.
func headerFields(h identitymodel.MessageHeader) map[uint64]any {
	return map[uint64]any{1: h.APIVersion, 2: string(h.Domain), 3: h.Environment,
		4: map[uint64]any{1: string(h.Resource.Kind), 2: string(h.Resource.InstanceID), 3: string(h.Resource.WalletID)},
		5: string(h.Algorithm), 6: h.KeyID[:], 7: uint64(h.CredentialVersion), 8: string(h.BodyType), 9: h.BodyHash[:]}
}

func sessionFields(p identitymodel.SessionReplay) map[uint64]any {
	return map[uint64]any{1: p.MessageID, 2: p.SessionID, 3: p.Sequence, 4: uint64(p.IssuedAt), 5: uint64(p.Expiry)}
}

func requestFields(r identitymodel.RequestBinding) map[uint64]any {
	return map[uint64]any{1: r.RequestID, 2: r.IdempotencyKey}
}

func ownerFields(m identitymodel.OwnerCommand) map[uint64]any {
	return map[uint64]any{1: headerFields(m.Header), 2: m.MessageID, 3: requestFields(m.Request), 4: m.CommandSequence, 5: m.PreviousCommandHash[:], 6: uint64(m.IssuedAt), 7: uint64(m.Expiry)}
}

func messageCases(t testing.TB, m modes) []messageCase {
	t.Helper()
	p := identitymodel.SessionReplay{MessageID: "message-1", SessionID: "session-1", Sequence: 1<<53 + 1, IssuedAt: 1700000000000, Expiry: 1700000060000}
	r := identitymodel.RequestBinding{RequestID: "request-1", IdempotencyKey: "idempotent-1"}
	sig := identitymodel.MessageSignature{3}
	a := identitymodel.SignedAgentRequest{Message: identitymodel.AgentRequest{Header: headerFixture(identitymodel.DomainAgentRequest), AgentID: "agent-a", Replay: p, Request: r}, Signature: sig}
	o := identitymodel.SignedOwnerCommand{Message: identitymodel.OwnerCommand{Header: headerFixture(identitymodel.DomainOwnerCommand), MessageID: "owner-message", Request: r, CommandSequence: 1, IssuedAt: p.IssuedAt, Expiry: p.Expiry}, Signature: sig}
	o.Message.Header.Resource = identitymodel.MessageResource{Kind: identitymodel.ResourceInstance, InstanceID: "instance-a"}
	o.Message.Header.BodyType = "owner.rotate.v1"
	recovery := identitymodel.SignedRecoveryCommand{Message: identitymodel.RecoveryCommand(o.Message), Signature: sig}
	recovery.Message.Header.Domain, recovery.Message.Header.BodyType = identitymodel.DomainRecoveryCommand, "recovery.start.v1"
	recovery.Message.Header.Resource = a.Message.Header.Resource
	peer := identitymodel.SignedPeerEnvelope{Message: identitymodel.PeerEnvelope{Header: headerFixture(identitymodel.DomainPeerEnvelope), SenderInstanceID: "instance-b", SenderDeviceID: "device-b", SenderRole: domaincore.RolePolicy, Replay: p, Request: r}, Signature: sig}
	peer.Message.Header.Resource = o.Message.Header.Resource
	peer.Message.Header.BodyType = "pairing.claim.v1"
	aw, err := signedAgentWire(a)
	if err != nil {
		t.Fatal(err)
	}
	ow, err := signedOwnerWire(o)
	if err != nil {
		t.Fatal(err)
	}
	rw, err := signedRecoveryWire(recovery)
	if err != nil {
		t.Fatal(err)
	}
	pw, err := signedPeerWire(peer)
	if err != nil {
		t.Fatal(err)
	}
	return []messageCase{
		{"agent", aw, map[uint64]any{1: map[uint64]any{1: headerFields(a.Message.Header), 2: a.Message.AgentID, 3: sessionFields(p), 4: requestFields(r)}, 2: sig[:]}, a, identitymodel.SignedAgentRequest{}, func(b []byte) (any, error) { return m.decodeAgent(b) }},
		{"owner", ow, map[uint64]any{1: ownerFields(o.Message), 2: sig[:]}, o, identitymodel.SignedOwnerCommand{}, func(b []byte) (any, error) { return m.decodeOwner(b) }},
		{"recovery", rw, map[uint64]any{1: ownerFields(identitymodel.OwnerCommand(recovery.Message)), 2: sig[:]}, recovery, identitymodel.SignedRecoveryCommand{}, func(b []byte) (any, error) { return m.decodeRecovery(b) }},
		{"peer", pw, map[uint64]any{1: map[uint64]any{1: headerFields(peer.Message.Header), 2: string(peer.Message.SenderInstanceID), 3: peer.Message.SenderDeviceID, 4: string(peer.Message.SenderRole), 5: sessionFields(p), 6: requestFields(r)}, 2: sig[:]}, peer, identitymodel.SignedPeerEnvelope{}, func(b []byte) (any, error) { return m.decodePeer(b) }},
	}
}

func marshalFixture(t testing.TB, m modes, value any) []byte {
	t.Helper()
	b, err := m.enc.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func cloneFields(src map[uint64]any) map[uint64]any {
	dst := make(map[uint64]any, len(src))
	for k, v := range src {
		switch x := v.(type) {
		case map[uint64]any:
			dst[k] = cloneFields(x)
		case []byte:
			dst[k] = bytes.Clone(x)
		default:
			dst[k] = v
		}
	}
	return dst
}

func fieldsAt(root map[uint64]any, path []uint64) map[uint64]any {
	for _, k := range path {
		root = root[k].(map[uint64]any)
	}
	return root
}

func mapPaths(root map[uint64]any) [][]uint64 {
	paths := [][]uint64{nil}
	for key, v := range root {
		if nested, ok := v.(map[uint64]any); ok {
			for _, child := range mapPaths(nested) {
				paths = append(paths, append([]uint64{key}, child...))
			}
		}
	}
	return paths
}

func rejectMessage(t testing.TB, tc messageCase, data []byte) {
	t.Helper()
	got, err := tc.decode(data)
	if err != errInvalidCBOR || !reflect.DeepEqual(got, tc.zero) {
		t.Fatalf("%s returned partial value or unexpected error: %#v, %v", tc.name, got, err)
	}
}

func TestMessageFieldNumbersAndRoundTrip(t *testing.T) {
	m := testModes(t)
	for _, tc := range messageCases(t, m) {
		t.Run(tc.name, func(t *testing.T) {
			got := marshalFixture(t, m, tc.wire)
			want := marshalFixture(t, m, tc.fields)
			if !bytes.Equal(got, want) {
				t.Fatal("field-number/type contract changed")
			}
			decoded, err := tc.decode(got)
			if err != nil || !reflect.DeepEqual(decoded, tc.want) {
				t.Fatalf("round trip: %#v, %v", decoded, err)
			}
			// Caller-owned input can be discarded after decoding; domain values
			// must not retain any of its mutable byte slices.
			clear(got)
			if !reflect.DeepEqual(decoded, tc.want) {
				t.Fatal("decoded message aliases input")
			}
		})
	}
}

func TestEveryMessageFieldRequiredAndNonNull(t *testing.T) {
	m := testModes(t)
	for _, tc := range messageCases(t, m) {
		t.Run(tc.name, func(t *testing.T) {
			for _, path := range mapPaths(tc.fields) {
				for key := range fieldsAt(tc.fields, path) {
					for _, missing := range []bool{true, false} {
						fields := cloneFields(tc.fields)
						at := fieldsAt(fields, path)
						if missing {
							delete(at, key)
						} else {
							at[key] = nil
						}
						rejectMessage(t, tc, marshalFixture(t, m, fields))
					}
				}
				fields := cloneFields(tc.fields)
				fieldsAt(fields, path)[99] = "UNTRUSTED-UNKNOWN-FIELD-CONTENT"
				rejectMessage(t, tc, marshalFixture(t, m, fields))
			}
		})
	}
}

func TestMessageWireTypesAndIntegerPrecision(t *testing.T) {
	m := testModes(t)
	for _, tc := range messageCases(t, m) {
		t.Run(tc.name, func(t *testing.T) {
			for _, path := range mapPaths(tc.fields) {
				for key, value := range fieldsAt(tc.fields, path) {
					var bad []any
					switch v := value.(type) {
					case uint64:
						bad = []any{float64(v), "100", "1e2", int64(-1), []byte{1}}
					case string:
						bad = []any{[]byte(v), uint64(1), true}
					case []byte:
						array := make([]uint64, len(v))
						for i, b := range v {
							array[i] = uint64(b)
						}
						bad = []any{v[:len(v)-1], append(bytes.Clone(v), 0), array, "hex-string"}
					case map[uint64]any:
						bad = []any{[]any{}, uint64(1), "object"}
					}
					for _, replacement := range bad {
						fields := cloneFields(tc.fields)
						fieldsAt(fields, path)[key] = replacement
						rejectMessage(t, tc, marshalFixture(t, m, fields))
					}
				}
			}
			// String aliases for integer field names are never accepted.
			fields := map[any]any{"1": tc.fields[1], uint64(2): tc.fields[2]}
			rejectMessage(t, tc, marshalFixture(t, m, fields))
			for _, bad := range []uint64{0, domaincore.MaxVersion + 1} {
				fields := cloneFields(tc.fields)
				fieldsAt(fields, []uint64{1, 1})[7] = bad
				rejectMessage(t, tc, marshalFixture(t, m, fields))
			}
		})
	}
}

func TestMessageFamilySeparationAndStableErrors(t *testing.T) {
	m := testModes(t)
	cases := messageCases(t, m)
	for _, source := range cases {
		b := marshalFixture(t, m, source.wire)
		for _, target := range cases {
			if target.name != source.name {
				rejectMessage(t, target, b)
			}
		}
		for _, d := range []string{string(identitymodel.DomainAuditEvent), string(identitymodel.DomainPolicyManifest), "UNKNOWN-DOMAIN-DO-NOT-ECHO"} {
			fields := cloneFields(source.fields)
			fieldsAt(fields, []uint64{1, 1})[2] = d
			rejectMessage(t, source, marshalFixture(t, m, fields))
		}
		for _, input := range [][]byte{nil, {0xf6}, append(bytes.Clone(b), 0), bytes.Repeat([]byte{0}, maxEncodedBytes+1)} {
			rejectMessage(t, source, input)
		}
	}
}

func TestSigningMessageExcludesSignatureAndCopiesBuffers(t *testing.T) {
	m := testModes(t)
	tc := messageCases(t, m)[0]
	original := tc.want.(identitymodel.SignedAgentRequest)
	wire, err := signedAgentWire(original)
	if err != nil {
		t.Fatal(err)
	}
	before := marshalFixture(t, m, wire.Message)
	wire.Signature[0] ^= 0xff
	if !bytes.Equal(before, marshalFixture(t, m, wire.Message)) {
		t.Fatal("signature entered its own signing payload")
	}
	if original.Signature[0] != 3 {
		t.Fatal("wire signature aliases domain value")
	}
	wire.Message.Header.BodyHash[0] ^= 0xff
	if bytes.Equal(before, marshalFixture(t, m, wire.Message)) || original.Message.Header.BodyHash[0] != 2 {
		t.Fatal("body commitment missing or aliased")
	}
	wire.Message.Header.KeyID[0] ^= 0xff
	if original.Message.Header.KeyID[0] != 1 {
		t.Fatal("key ID alias")
	}
	// Typed admission cannot be bypassed with an uninitialized/invalid value.
	if _, err := signedAgentWire(identitymodel.SignedAgentRequest{}); err == nil {
		t.Fatal("empty Agent message")
	}
	if _, err := signedOwnerWire(identitymodel.SignedOwnerCommand{}); err == nil {
		t.Fatal("empty Owner message")
	}
	if _, err := signedRecoveryWire(identitymodel.SignedRecoveryCommand{}); err == nil {
		t.Fatal("empty recovery message")
	}
	if _, err := signedPeerWire(identitymodel.SignedPeerEnvelope{}); err == nil {
		t.Fatal("empty peer message")
	}
}

func FuzzSignedMessageSchemas(f *testing.F) {
	m := testModes(f)
	cases := messageCases(f, m)
	for _, tc := range cases {
		f.Add(marshalFixture(f, m, tc.wire))
	}
	f.Add([]byte{0xf6})
	f.Add([]byte{0xa0})
	f.Fuzz(func(t *testing.T, data []byte) {
		before := bytes.Clone(data)
		for _, tc := range cases {
			value, err := tc.decode(data)
			if err != nil {
				if err != errInvalidCBOR || !reflect.DeepEqual(value, tc.zero) {
					t.Fatalf("%s leaked partial result/error", tc.name)
				}
			} else if err := value.(interface{ Validate() error }).Validate(); err != nil {
				t.Fatal("invalid domain message admitted")
			}
		}
		if !bytes.Equal(before, data) {
			t.Fatal("input modified")
		}
	})
}
