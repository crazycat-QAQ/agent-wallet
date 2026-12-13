package tauruscmp

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/taurusgroup/multi-party-sig/pkg/ecdsa"
	"github.com/taurusgroup/multi-party-sig/pkg/math/curve"
	"github.com/taurusgroup/multi-party-sig/pkg/protocol"
)

func descriptor(t testing.TB) m.Descriptor {
	t.Helper()
	raw, e := os.ReadFile("../../../../../protocol/testdata/mpc-session-v1/descriptor.json")
	if e != nil {
		t.Fatal(e)
	}
	var vector struct{ Wire string }
	if e = json.Unmarshal(raw, &vector); e != nil {
		t.Fatal(e)
	}
	wire, e := hex.DecodeString(vector.Wire)
	if e != nil {
		t.Fatal(e)
	}
	c, e := canonicalcbor.NewMPCEnvelopeCodec()
	if e != nil {
		t.Fatal(e)
	}
	d, e := c.DecodeDescriptor(wire)
	if e != nil {
		t.Fatal(e)
	}
	d.Scope.Operation = m.OperationContext{Kind: m.Keygen, WalletCreationID: "CREATE1", OwnerCommandHash: identity.MessageDigest{1}}
	return d
}

// Shape-only test transport. The double-node integration exercises real Device signatures.
func envelope(t testing.TB, d m.Descriptor, from m.Participant, round m.Round, data []byte) m.Envelope {
	t.Helper()
	h := m.Header{Scope: d.Scope, Sender: from.Sender(), Round: round.Number, MessageType: round.Type, MessageID: round.ID, Broadcast: round.Broadcast, IssuedAt: d.CreatedAt, ExpiresAt: d.CreatedAt + 1000, PayloadBytes: uint64(len(data)), PayloadHash: identity.MessageDigest{1}}
	env, e := m.NewEnvelope(h, data, identity.MessageSignature{1})
	if e != nil {
		t.Fatal(e)
	}
	return env
}
func TestMessageBindsBothLayers(t *testing.T) {
	d := descriptor(t)
	a, e := newSession(d, core.RoleLocal)
	if e != nil {
		t.Fatal(e)
	}
	b, e := newSession(d, core.RolePolicy)
	if e != nil {
		t.Fatal(e)
	}
	for _, broadcast := range []bool{true, false} {
		msg := &protocol.Message{From: a.self, Protocol: a.protocol, RoundNumber: 4, SSID: bytes.Repeat([]byte{7}, 64), Data: []byte{0xa0}, Broadcast: broadcast}
		if !broadcast {
			msg.To = a.other
		}
		round, raw, e := a.outbound(msg)
		if e != nil {
			t.Fatal(e)
		}
		env := envelope(t, d, d.Local, round, raw)
		got, e := b.inbound(env)
		env.Destroy()
		if e != nil || got.From != msg.From || got.To != msg.To || got.Broadcast != broadcast || !bytes.Equal(got.Data, msg.Data) {
			t.Fatal("wrong translation", e)
		}
		env = envelope(t, d, d.Local, round, raw)
		env.Header.Broadcast = !broadcast
		if _, e = b.inbound(env); e == nil {
			t.Fatal("inner/outer broadcast mismatch")
		}
		env.Destroy()
		env = envelope(t, d, d.Local, round, append(raw, 0))
		if _, e = b.inbound(env); e == nil {
			t.Fatal("trailing bytes accepted")
		}
		env.Destroy()
		bad := *msg
		bad.From = a.other
		badRaw, _ := bad.MarshalBinary()
		env = envelope(t, d, d.Local, round, badRaw)
		if _, e = b.inbound(env); e == nil {
			t.Fatal("signed sender differs from CMP sender")
		}
		env.Destroy()
		env = envelope(t, d, d.Local, round, []byte{0xff})
		if _, e = b.inbound(env); e == nil {
			t.Fatal("malformed CBOR accepted")
		}
		env.Destroy()
	}
	long := strings.Repeat("A", 128)
	if coordinate("party-a") != "party-a" || len(coordinate(long)) != 32 || coordinate(long) == coordinate(long[:127]+"B") {
		t.Fatal("long party identity collapsed")
	}
}
func TestSignatureTranslationIsImmutableAndRecoverable(t *testing.T) {
	k, e := crypto.GenerateKey()
	if e != nil {
		t.Fatal(e)
	}
	var digest [32]byte
	digest[0] = 0x42
	want, e := crypto.Sign(digest[:], k)
	if e != nil {
		t.Fatal(e)
	}
	public := [33]byte(crypto.CompressPubkey(&k.PublicKey))
	g := curve.Secp256k1{}
	r, s := g.NewPoint(), g.NewScalar()
	if r.UnmarshalBinary(append([]byte{want[64] + 2}, want[:32]...)) != nil || s.UnmarshalBinary(want[32:64]) != nil {
		t.Fatal("fixture")
	}
	for _, sig := range []*ecdsa.Signature{{R: r, S: s}, {R: r.Negate(), S: g.NewScalar().Set(s).Negate()}} {
		before, _ := sig.S.MarshalBinary()
		got, e := signatureBytes(sig, public, digest)
		after, _ := sig.S.MarshalBinary()
		if e != nil || !bytes.Equal(got[:], want) || !bytes.Equal(before, after) {
			t.Fatal("invalid or mutated signature", e)
		}
		recovered, e := crypto.SigToPub(digest[:], got[:])
		if e != nil || !bytes.Equal(public[:], crypto.CompressPubkey(recovered)) {
			t.Fatal("wrong signer")
		}
	}
	public[0] = 4
	if _, e = signatureBytes(&ecdsa.Signature{R: r, S: s}, public, digest); e == nil {
		t.Fatal("bad point prefix")
	}
}
